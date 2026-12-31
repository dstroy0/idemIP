// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for dns, modeled on test_phy. It tests the CONTRACT, not the protocol:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two resolvers share not one byte
//   4. a canary past IDEMIP_DNS_BORROW proves nothing wrote outside the map
//   5. the four tables abut, each at its published offset, and the last one ends at the borrow
//   6. clear leaves every region zeroed, flush empties the cache alone, and an unbound borrow is
//      refused
//
// Nothing here reads a table entry's fields: those are the .c's, and only the offsets are public.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/dns/dns.h"
#include "src/ms.h"

#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_DNS_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_DNS_BORROW + 16))
static embed_u8 *work_b;

static const IdemIpDnsCfg g_cfg = {.netif = 0u, .retries = 3u};
static const IdemIpDnsCfg g_cfg_b = {.netif = 1u, .retries = 2u};

// One server of each family. RFC 1035 sec 4.2.1 puts the service on port 53.
static const embed_u8 g_v4[4] = {192u, 0u, 2u, 53u};
static const embed_u8 g_v6[IDEMIP_DNS_ADDR_LEN] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x35};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_DNS_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_DNS_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_DNS_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_DNS_BORROW");
    }
}

// The millisecond every entry that stamps or tests a deadline is handed. A tick moves it and it
// stays there for the calls between two ticks, which is exactly what the context clock used to do on
// its own. The difference is that a caller can set it WITHOUT ticking, so a resolver that resolves
// before its first tick no longer stamps everything against zero.
static embed_u32 g_now_ms;

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_dns);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_dns);
    g_now_ms = 0u;
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    Dns.clear(work_a);
    Dns.clear(work_b);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

static void bind_ok(embed_u8 *w, const IdemIpDnsCfg *cfg)
{
    IDEMIP_DNS_IO(w)->bind_args.cfg = cfg;
    Dns.bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(w)->status);
}

// --- the borrow --------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    Dns.clear(EMBED_NULL);
    Dns.bind(EMBED_NULL);
    Dns.set_server(EMBED_NULL);
    Dns.query(EMBED_NULL);
    Dns.lookup(EMBED_NULL);
    Dns.build(EMBED_NULL);
    Dns.input(EMBED_NULL);
    Dns.tick(EMBED_NULL);
    Dns.cancel(EMBED_NULL);
    Dns.flush(EMBED_NULL);
    Dns.forget_servers(EMBED_NULL);
    Dns.wait(EMBED_NULL);
    Dns.fail(EMBED_NULL);
    TEST_PASS();
}

// Six regions, so each has to start where the one before it ends, and the last has to end at the
// borrow. A gap wastes bytes and an overlap corrupts a neighbor.
void test_the_published_offsets_abut_and_fill_the_borrow(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DNS_OFF_IO);
    TEST_ASSERT_TRUE(IDEMIP_DNS_OFF_IO + EMBED_SIZEOF(DnsIo) <= IDEMIP_DNS_OFF_CTX);
    TEST_ASSERT_TRUE(IDEMIP_DNS_OFF_CTX < IDEMIP_DNS_OFF_QUERIES);

    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_OFF_ENTRIES,
                           (embed_word)IDEMIP_DNS_OFF_QUERIES + (IDEMIP_DNS_QUERIES << IDEMIP_DNS_QUERY_ENTRY_SHIFT));
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_OFF_NAMES,
                           (embed_word)IDEMIP_DNS_OFF_ENTRIES + (IDEMIP_DNS_ENTRIES << IDEMIP_DNS_ENTRY_SHIFT));
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_OFF_SERVERS,
                           (embed_word)IDEMIP_DNS_OFF_NAMES + (IDEMIP_DNS_NAMES << IDEMIP_DNS_NAME_SHIFT));
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_OFF_TEXTS,
                           (embed_word)IDEMIP_DNS_OFF_SERVERS + (IDEMIP_DNS_SERVERS << IDEMIP_DNS_SERVER_ENTRY_SHIFT));
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_OFF_ADDRS,
                           (embed_word)IDEMIP_DNS_OFF_TEXTS +
                               ((IDEMIP_ENABLE_DNS_PTR * IDEMIP_DNS_PTRS) << IDEMIP_DNS_NAME_SHIFT));
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_BORROW,
                           (embed_word)IDEMIP_DNS_OFF_ADDRS +
                               ((embed_word)IDEMIP_DNS_NAMES * IDEMIP_DNS_ADDRESSES * IDEMIP_DNS_ADDR_LEN));
}

// Every region starts on IDEMIP_ALIGN, since a table entry is read through a struct pointer.
void test_every_published_offset_is_aligned(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DNS_OFF_CTX % IDEMIP_ALIGN);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DNS_OFF_QUERIES % IDEMIP_ALIGN);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DNS_OFF_ENTRIES % IDEMIP_ALIGN);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DNS_OFF_NAMES % IDEMIP_ALIGN);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DNS_OFF_SERVERS % IDEMIP_ALIGN);
}

// One name per question and one per cached answer, at fixed indices, so a name region is reached by a
// shift and never searched for.
void test_the_name_table_holds_one_name_per_question_and_answer(void)
{
    TEST_ASSERT_EQUAL_UINT(IDEMIP_DNS_QUERIES + IDEMIP_DNS_ENTRIES, IDEMIP_DNS_NAMES);
    TEST_ASSERT_TRUE((1u << IDEMIP_DNS_NAME_SHIFT) >= IDEMIP_DNS_NAME_MAX);
    TEST_ASSERT_TRUE(IDEMIP_DNS_NAME_MAX >= 256u);
}

void test_the_io_macro_lands_on_the_published_offset(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_DNS_OFF_IO, IDEMIP_DNS_IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_DNS_OFF_IO, IDEMIP_DNS_IO(work_b));
}

// clear zeroes the whole borrow apart from its mark, so every question and every cached answer is free again.
void test_clear_zeroes_the_regions(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xA5, .bytes = IDEMIP_DNS_BORROW);
    Dns.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    embed_u32 marked = 0u;
    for (embed_word i = IDEMIP_DNS_OFF_CTX; i < IDEMIP_DNS_OFF_QUERIES; i++)
    {
        marked += (work_a[i] != 0u) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), marked);
    for (embed_word i = IDEMIP_DNS_OFF_QUERIES; i < IDEMIP_DNS_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work_a[i], "clear left a byte of a region set");
    }
    TEST_ASSERT_NULL(IDEMIP_DNS_IO(work_a)->bind_args.cfg);
    TEST_ASSERT_NULL(IDEMIP_DNS_IO(work_a)->query_args.name);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DNS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DNS_IO(work_a)->xid);
}

void test_clear_touches_one_borrow_only(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xA5, .bytes = IDEMIP_DNS_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b, .val = 0xA5, .bytes = IDEMIP_DNS_BORROW);
    Dns.clear(work_a);

    for (embed_word i = 0; i < IDEMIP_DNS_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xA5u, work_b[i], "clearing one borrow wrote into the other");
    }
}

// The borrow IS the resolver. Every entry that writes is run against one borrow while the other is
// watched byte for byte, which is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    IDEMIP_DNS_IO(work_a)->bind_args.cfg = &g_cfg;
    IDEMIP_DNS_IO(work_b)->bind_args.cfg = &g_cfg_b;
    TEST_ASSERT_EQUAL_PTR(&g_cfg, IDEMIP_DNS_IO(work_a)->bind_args.cfg);
    TEST_ASSERT_EQUAL_PTR(&g_cfg_b, IDEMIP_DNS_IO(work_b)->bind_args.cfg);

    // b is armed to zero and never handed to an entry.
    arm(work_b, WORK_B_BYTES);

    Dns.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    IDEMIP_DNS_IO(work_a)->server_args.index = 0u;
    IDEMIP_DNS_IO(work_a)->server_args.addr = g_v4;
    IDEMIP_DNS_IO(work_a)->server_args.ipv6 = EMBED_FALSE;
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    Dns.flush(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    for (embed_word i = 0; i < IDEMIP_DNS_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work_b[i], "work on one borrow reached the other");
    }
}

void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    bind_ok(work_a, &g_cfg);

    IDEMIP_DNS_IO(work_b)->bind_args.cfg = EMBED_NULL;
    Dns.bind(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_b)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_PTR(&g_cfg, IDEMIP_DNS_IO(work_a)->bind_args.cfg);

    Dns.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

void test_unbound_borrow_refuses_work(void)
{
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    Dns.lookup(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    Dns.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    Dns.cancel(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    Dns.flush(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    void (*const more[])(embed_u8 *) = {Dns.forget_servers, Dns.wait, Dns.fail};
    for (embed_word i = 0u; i < EMBED_SIZEOF(more) / EMBED_SIZEOF(more[0]); i++)
    {
        IDEMIP_DNS_IO(work_a)->status = IDEMIP_OK;
        more[i](work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    }
}

void test_clear_does_not_bind(void)
{
    Dns.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// --- bind --------------------------------------------------------------------

void test_bind_refuses_an_unusable_cfg(void)
{
    IDEMIP_DNS_IO(work_a)->bind_args.cfg = EMBED_NULL;
    Dns.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IdemIpDnsCfg bad = g_cfg;
    IDEMIP_DNS_IO(work_a)->bind_args.cfg = &bad;

    bad.retries = 0u;
    Dns.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a cfg that never asks was accepted");

    // RFC 9520 sec 3.1: "A resolver MUST NOT retry a given query to a server address over a given DNS transport more
    // than twice (i.e., three queries in total)"
    bad.retries = 4u;
    Dns.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a cfg with a fourth try was accepted");

    bad = g_cfg;
    bad.netif = (embed_u8)IDEMIP_NETIF_COUNT;
    Dns.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "an interface index past the count was accepted");
}

void test_bind_accepts_a_complete_cfg(void)
{
    bind_ok(work_a, &g_cfg);
}

// --- the server table --------------------------------------------------------

void test_set_server_refuses_a_slot_outside_the_table(void)
{
    bind_ok(work_a, &g_cfg);
    IDEMIP_DNS_IO(work_a)->server_args.index = (embed_u8)IDEMIP_DNS_SERVERS;
    IDEMIP_DNS_IO(work_a)->server_args.addr = g_v4;
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

void test_set_server_refuses_a_null_address(void)
{
    bind_ok(work_a, &g_cfg);
    IDEMIP_DNS_IO(work_a)->server_args.index = 0u;
    IDEMIP_DNS_IO(work_a)->server_args.addr = EMBED_NULL;
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// Both families go in the same table, an IPv4 address occupying the first four octets of an entry.
void test_set_server_takes_both_families(void)
{
    bind_ok(work_a, &g_cfg);

    IDEMIP_DNS_IO(work_a)->server_args.index = 0u;
    IDEMIP_DNS_IO(work_a)->server_args.addr = g_v4;
    IDEMIP_DNS_IO(work_a)->server_args.ipv6 = EMBED_FALSE;
    IDEMIP_DNS_IO(work_a)->server_args.port = 0u;
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->server_args.index = (embed_u8)(IDEMIP_DNS_SERVERS - 1u);
    IDEMIP_DNS_IO(work_a)->server_args.addr = g_v6;
    IDEMIP_DNS_IO(work_a)->server_args.ipv6 = EMBED_TRUE;
    IDEMIP_DNS_IO(work_a)->server_args.zone = 1u;
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// A server entry is written inside its own slot, so the slot beside it keeps whatever it held.
void test_set_server_writes_inside_its_own_slot(void)
{
    bind_ok(work_a, &g_cfg);
    const embed_word stride = (embed_word)1u << IDEMIP_DNS_SERVER_ENTRY_SHIFT;
    embed_u8 *table = work_a + IDEMIP_DNS_OFF_SERVERS;
    fill_bytes(table, 0xC3, (embed_word)IDEMIP_DNS_SERVERS << IDEMIP_DNS_SERVER_ENTRY_SHIFT);

    IDEMIP_DNS_IO(work_a)->server_args.index = 0u;
    IDEMIP_DNS_IO(work_a)->server_args.addr = g_v6;
    IDEMIP_DNS_IO(work_a)->server_args.ipv6 = EMBED_TRUE;
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    for (embed_word i = stride; i < ((embed_word)IDEMIP_DNS_SERVERS << IDEMIP_DNS_SERVER_ENTRY_SHIFT); i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, table[i], "a server write reached the next slot");
    }
}

// --- cancel and flush --------------------------------------------------------

void test_cancel_refuses_a_slot_outside_the_table(void)
{
    bind_ok(work_a, &g_cfg);
    IDEMIP_DNS_IO(work_a)->cancel_args.query = (embed_u8)IDEMIP_DNS_QUERIES;
    Dns.cancel(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// A slot holding no question has nothing to drop, and asking again cannot change that, so it is ERR
// and not BUSY.
void test_cancel_of_a_free_slot_is_refused(void)
{
    bind_ok(work_a, &g_cfg);
    IDEMIP_DNS_IO(work_a)->cancel_args.query = 0u;
    Dns.cancel(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// flush empties the answers and the names those answers own, and leaves the questions and the servers
// exactly as they were.
void test_flush_empties_the_cache_alone(void)
{
    bind_ok(work_a, &g_cfg);

    const embed_word queries = (embed_word)IDEMIP_DNS_QUERIES << IDEMIP_DNS_QUERY_ENTRY_SHIFT;
    const embed_word entries = (embed_word)IDEMIP_DNS_ENTRIES << IDEMIP_DNS_ENTRY_SHIFT;
    const embed_word servers = (embed_word)IDEMIP_DNS_SERVERS << IDEMIP_DNS_SERVER_ENTRY_SHIFT;
    const embed_word query_names = (embed_word)IDEMIP_DNS_QUERIES << IDEMIP_DNS_NAME_SHIFT;
    const embed_word answer_names = (embed_word)IDEMIP_DNS_ENTRIES << IDEMIP_DNS_NAME_SHIFT;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_DNS_OFF_QUERIES, .val = 0xC3, .bytes = queries);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_DNS_OFF_ENTRIES, .val = 0xC3, .bytes = entries);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_DNS_OFF_NAMES, .val = 0xC3,
               .bytes = query_names + answer_names);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_DNS_OFF_SERVERS, .val = 0xC3, .bytes = servers);

    Dns.flush(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    for (embed_word i = 0; i < entries; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work_a[IDEMIP_DNS_OFF_ENTRIES + i], "flush left a cached answer");
    }
    for (embed_word i = 0; i < answer_names; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work_a[IDEMIP_DNS_OFF_NAMES + query_names + i],
                                       "flush left a cached answer's name");
    }
    for (embed_word i = 0; i < queries; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_a[IDEMIP_DNS_OFF_QUERIES + i], "flush dropped a question");
    }
    for (embed_word i = 0; i < query_names; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_a[IDEMIP_DNS_OFF_NAMES + i], "flush dropped a question's name");
    }
    for (embed_word i = 0; i < servers; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_a[IDEMIP_DNS_OFF_SERVERS + i], "flush dropped a server");
    }
}

// --- the wire constants ------------------------------------------------------

// RFC 1035 sec 4.1.1: six 16-bit header fields, and a flags word every bit of which belongs to one
// field.
void test_the_header_map_is_as_the_rfc_prints_it(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DNS_HDR_OFF_ID);
    TEST_ASSERT_EQUAL_UINT(2u, IDEMIP_DNS_HDR_OFF_FLAGS);
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_DNS_HDR_OFF_QDCOUNT);
    TEST_ASSERT_EQUAL_UINT(6u, IDEMIP_DNS_HDR_OFF_ANCOUNT);
    TEST_ASSERT_EQUAL_UINT(8u, IDEMIP_DNS_HDR_OFF_NSCOUNT);
    TEST_ASSERT_EQUAL_UINT(10u, IDEMIP_DNS_HDR_OFF_ARCOUNT);
    TEST_ASSERT_EQUAL_UINT(12u, IDEMIP_DNS_HDR_LEN);

    TEST_ASSERT_EQUAL_HEX16(0x8000u, IDEMIP_DNS_FLAG_QR);
    TEST_ASSERT_EQUAL_HEX16(0x7800u, IDEMIP_DNS_FLAG_OPCODE);
    TEST_ASSERT_EQUAL_HEX16(0x0400u, IDEMIP_DNS_FLAG_AA);
    TEST_ASSERT_EQUAL_HEX16(0x0200u, IDEMIP_DNS_FLAG_TC);
    TEST_ASSERT_EQUAL_HEX16(0x0100u, IDEMIP_DNS_FLAG_RD);
    TEST_ASSERT_EQUAL_HEX16(0x0080u, IDEMIP_DNS_FLAG_RA);
    TEST_ASSERT_EQUAL_HEX16(0x000Fu, IDEMIP_DNS_FLAG_RCODE);
}

// RFC 1035 sec 3.2.2 and sec 3.2.4 the TYPE and CLASS values, RFC 3596 sec 2.1 the AAAA type, and
// sec 2.3.4 with sec 4.2.1 the limits.
void test_the_type_and_class_values_are_as_the_rfc_prints_them(void)
{
    TEST_ASSERT_EQUAL_INT(1, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_DNS_TYPE_NS);
    TEST_ASSERT_EQUAL_INT(5, IDEMIP_DNS_TYPE_CNAME);
    TEST_ASSERT_EQUAL_INT(12, IDEMIP_DNS_TYPE_PTR);
    TEST_ASSERT_EQUAL_INT(16, IDEMIP_DNS_TYPE_TXT);
    TEST_ASSERT_EQUAL_INT(28, IDEMIP_DNS_TYPE_AAAA);
    TEST_ASSERT_EQUAL_UINT(1u, IDEMIP_DNS_CLASS_IN);
    TEST_ASSERT_EQUAL_UINT(53u, IDEMIP_DNS_PORT);
    TEST_ASSERT_EQUAL_UINT(512u, IDEMIP_DNS_MSG_MAX);
    TEST_ASSERT_EQUAL_UINT(63u, IDEMIP_DNS_LABEL_MAX);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, IDEMIP_DNS_LABEL_PTR);
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_DNS_A_RDLEN);
    TEST_ASSERT_EQUAL_UINT(16u, IDEMIP_DNS_AAAA_RDLEN);
}

// RFC 1035 sec 4.1.1 prints the six response codes this resolver acts on.
void test_the_rcodes_are_as_the_rfc_prints_them(void)
{
    TEST_ASSERT_EQUAL_INT(0, IDEMIP_DNS_RCODE_NO_ERROR);
    TEST_ASSERT_EQUAL_INT(1, IDEMIP_DNS_RCODE_FORMAT_ERR);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_DNS_RCODE_SERVER_FAIL);
    TEST_ASSERT_EQUAL_INT(3, IDEMIP_DNS_RCODE_NAME_ERR);
    TEST_ASSERT_EQUAL_INT(4, IDEMIP_DNS_RCODE_NOT_IMPL);
    TEST_ASSERT_EQUAL_INT(5, IDEMIP_DNS_RCODE_REFUSED);
}

// =============================================================================
// The behavior suite. Vectors come from RFC 1035 sec 4.1.1, 4.1.2, 4.1.3 and the sec 4.1.4 figure,
// from RFC 2181 sec 5.2, 5.4, 8 and 9, and from RFC 5452 sec 5, 6, 9.1 and 9.2.
// =============================================================================

#define XID 0x1234u
#define SPORT 0xC000u
#define NAME "example.com"
// "example.com" as sec 4.1.2 labels behind the sec 4.1.1 header: 12 is the QNAME, 20 the "com" label,
// 25 the QTYPE, 29 the first answer record.
#define OFF_QNAME 12u
#define OFF_COM 20u
#define OFF_QTYPE 25u
#define OFF_AN 29u

static embed_u8 g_msg[600];
static const embed_u8 g_ans4[4] = {192u, 0u, 2u, 10u};
static const embed_u8 g_ans6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a};
static const embed_u8 g_v4_other[4] = {198u, 51u, 100u, 53u};

static embed_word w16(embed_u8 *p, embed_word at, embed_u16 v)
{
    p[at] = (embed_u8)(v >> 8);
    p[at + 1u] = (embed_u8)(v & 0xFFu);
    return at + 2u;
}

static embed_word w32(embed_u8 *p, embed_word at, embed_u32 v)
{
    p[at] = (embed_u8)(v >> 24);
    p[at + 1u] = (embed_u8)((v >> 16) & 0xFFu);
    p[at + 2u] = (embed_u8)((v >> 8) & 0xFFu);
    p[at + 3u] = (embed_u8)(v & 0xFFu);
    return at + 4u;
}

// RFC 1035 sec 4.1.2 QNAME form: a length octet, that many octets, and a zero octet for the root.
static embed_word wname(embed_u8 *p, embed_word at, const char *dotted)
{
    embed_word k = 0;
    while (dotted[k] != '\0')
    {
        embed_word n = 0;
        while ((dotted[k + n] != '\0') && (dotted[k + n] != '.'))
        {
            n++;
        }
        p[at++] = (embed_u8)n;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = p + at, .at = dotted + k, .size = n);
        at += n;
        k += n;
        if (dotted[k] == '.')
        {
            k++;
        }
    }
    p[at++] = 0u;
    return at;
}

// RFC 1035 sec 4.1.4: "| 1  1|                OFFSET                   |"
static embed_word wptr(embed_u8 *p, embed_word at, embed_u16 target)
{
    p[at] = (embed_u8)(IDEMIP_DNS_LABEL_PTR | (embed_u8)(target >> 8));
    p[at + 1u] = (embed_u8)(target & 0xFFu);
    return at + 2u;
}

// RFC 1035 sec 4.1.3: TYPE, CLASS, TTL, RDLENGTH, RDATA behind a NAME the caller already wrote.
static embed_word wrr(embed_u8 *p, embed_word at, embed_u16 type, embed_u16 cls, embed_u32 ttl, const embed_u8 *rd,
                      embed_word rdlen)
{
    at = w16(p, at, type);
    at = w16(p, at, cls);
    at = w32(p, at, ttl);
    at = w16(p, at, (embed_u16)rdlen);
    if (rdlen != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = p + at, .at = rd, .size = rdlen);
    }
    return at + rdlen;
}

static void mhdr(embed_u16 id, embed_u16 flags, embed_u16 qd, embed_u16 an)
{
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ID, id);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS, flags);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_QDCOUNT, qd);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ANCOUNT, an);
}

// The whole of a well-formed response: header, echoed question, and one answer record whose owner is
// a sec 4.1.4 pointer at the echoed QNAME, which is what a real server writes.
static embed_word good_response(const char *name, embed_u16 type, embed_u32 ttl, const embed_u8 *rd, embed_word rdlen)
{
    mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_FLAG_RA), 1u, 1u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, name);
    at = w16(g_msg, at, type);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    return wrr(g_msg, at, type, IDEMIP_DNS_CLASS_IN, ttl, rd, rdlen);
}

// The two local addresses a host has on the bound interface, so RFC 5452 sec 9.1's "Destination
// address against query source address" has something to tell apart.
static const embed_u8 g_local_a[4] = {192u, 0u, 2u, 10u};
static const embed_u8 g_local_b[4] = {192u, 0u, 2u, 11u};

static void deliver_to(embed_u8 *w, embed_word len, const embed_u8 *src, embed_u16 sport, embed_u16 dport,
                       const embed_u8 *dst)
{
    IDEMIP_DNS_IO(w)->input_args.msg = g_msg;
    IDEMIP_DNS_IO(w)->input_args.len = len;
    IDEMIP_DNS_IO(w)->input_args.src = src;
    IDEMIP_DNS_IO(w)->input_args.dst = dst;
    IDEMIP_DNS_IO(w)->input_args.src_port = sport;
    IDEMIP_DNS_IO(w)->input_args.dst_port = dport;
    IDEMIP_DNS_IO(w)->input_args.ipv6 = EMBED_FALSE;
    IDEMIP_DNS_IO(w)->input_args.tcp = EMBED_FALSE;
    IDEMIP_DNS_IO(w)->now_ms = g_now_ms;
    Dns.input(w);
}

static void deliver(embed_u8 *w, embed_word len, const embed_u8 *src, embed_u16 sport, embed_u16 dport)
{
    deliver_to(w, len, src, sport, dport, EMBED_NULL);
}

static void deliver_ok(embed_u8 *w, embed_word len)
{
    deliver(w, len, g_v4, IDEMIP_DNS_PORT, SPORT);
}

static void server_at(embed_u8 *w, embed_u8 index, const embed_u8 *addr)
{
    IDEMIP_DNS_IO(w)->server_args.index = index;
    IDEMIP_DNS_IO(w)->server_args.addr = addr;
    IDEMIP_DNS_IO(w)->server_args.ipv6 = EMBED_FALSE;
    IDEMIP_DNS_IO(w)->server_args.port = 0u;
    IDEMIP_DNS_IO(w)->server_args.zone = 0u;
    Dns.set_server(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(w)->status);
}

// bind, one server, one registered question about NAME for the given type.
static embed_u8 ask(embed_u8 *w, const char *name, embed_u16 type)
{
    bind_ok(w, &g_cfg);
    server_at(w, 0u, g_v4);
    IDEMIP_DNS_IO(w)->query_args.name = name;
    IDEMIP_DNS_IO(w)->query_args.type = type;
    IDEMIP_DNS_IO(w)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(w)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(w)->status);
    return IDEMIP_DNS_IO(w)->query;
}

static embed_u8 g_out[IDEMIP_DNS_MSG_MAX];

static void put_on_the_wire_from(embed_u8 *w, embed_u8 slot, const embed_u8 *src)
{
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    IDEMIP_DNS_IO(w)->build_args.out = g_out;
    IDEMIP_DNS_IO(w)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(w)->build_args.query = slot;
    IDEMIP_DNS_IO(w)->build_args.src = src;
    IDEMIP_DNS_IO(w)->now_ms = g_now_ms;
    Dns.build(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(w)->status);
}

static void put_on_the_wire(embed_u8 *w, embed_u8 slot)
{
    put_on_the_wire_from(w, slot, EMBED_NULL);
}

// The octets of the RFC 6891 sec 6.1.1 OPT record behind each question.
#define OPT_TAIL ((embed_word)(IDEMIP_ENABLE_DNS_EDNS ? IDEMIP_DNS_OPT_LEN : 0u))

// RFC 6891 sec 7: a server without EDNS answers FORMERR with no OPT record, and the question about NAME
// goes on the wire again without one. It then takes the RFC 1035 sec 4.2.1 path of 512 octets. With
// IDEMIP_ENABLE_DNS_EDNS off, the question already has no OPT record.
static void drop_opt(embed_u8 *w, embed_u8 slot)
{
#if IDEMIP_ENABLE_DNS_EDNS
    const embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_RCODE_FORMAT_ERR));
    deliver_ok(w, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(w)->status);
    put_on_the_wire(w, slot);
#endif
    (void)slot;
    TEST_ASSERT_FALSE(IDEMIP_DNS_IO(w)->edns);
}

static void run_tick(embed_u8 *w, embed_u32 now_ms)
{
    g_now_ms = now_ms;
    IDEMIP_DNS_IO(w)->now_ms = now_ms;
    Dns.tick(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(w)->status);
}

static void look(embed_u8 *w, const char *name, embed_u16 type)
{
    IDEMIP_DNS_IO(w)->lookup_args.name = name;
    IDEMIP_DNS_IO(w)->lookup_args.type = type;
    IDEMIP_DNS_IO(w)->now_ms = g_now_ms;
    Dns.lookup(w);
}

// --- query registration ------------------------------------------------------

// RFC 5452 sec 9.2: a source port comes "from the range of available ports (53, or 1024 and above)".
// A port below that is predictable ground the section rules out, and it cannot become legal later, so
// it is ERR.
void test_query_refuses_a_source_port_the_rfc_forbids(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;

    IDEMIP_DNS_IO(work_a)->query_args.src_port = 0u;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)(IDEMIP_DNS_SRC_PORT_MIN - 1u);
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // The section names 53 itself as available, so it is taken.
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)IDEMIP_DNS_PORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 5452 sec 9.2: "Use an unpredictable query ID for outgoing queries, utilizing the full range
// available (0-65535)", so no ID value may be refused, zero included.
void test_query_takes_any_id_in_the_full_range(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;

    IDEMIP_DNS_IO(work_a)->query_args.xid = 0u;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DNS_IO(work_a)->xid);

    IDEMIP_DNS_IO(work_a)->cancel_args.query = IDEMIP_DNS_IO(work_a)->query;
    Dns.cancel(work_a);
    IDEMIP_DNS_IO(work_a)->query_args.xid = 0xFFFFu;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0xFFFFu, IDEMIP_DNS_IO(work_a)->xid);
}

// RFC 7766 sec 6.2.1: "clients MUST NOT reuse the DNS Message ID of an in-flight query on that connection in order to
// avoid Message ID collisions." The caller draws each ID, and a draw can give the one of a question that is out.
//
// RFC 1035 sec 7.1: "Since a resolver must be able to multiplex multiple requests if it is to perform its function
// efficiently"
void test_two_questions_that_are_out_have_two_ids(void)
{
    static const char *const names[] = {"a.example", "b.example", "c.example", "d.example"};
    embed_u16 ids[4];
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    for (embed_word i = 0u; i < 4u; i++)
    {
        IDEMIP_DNS_IO(work_a)->query_args.name = names[i];
        IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
        IDEMIP_DNS_IO(work_a)->query_args.xid = 0xFFFFu;
        IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)(SPORT + i);
        Dns.query(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
        ids[i] = IDEMIP_DNS_IO(work_a)->xid;
        for (embed_word j = 0u; j < i; j++)
        {
            TEST_ASSERT_TRUE_MESSAGE(ids[j] != ids[i], "two questions have one ID");
        }
    }
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, ids[0]);
    // The ID of a question that ended is free.
    IDEMIP_DNS_IO(work_a)->cancel_args.query = 0u;
    Dns.cancel(work_a);
    IDEMIP_DNS_IO(work_a)->query_args.name = "e.example";
    IDEMIP_DNS_IO(work_a)->query_args.xid = 0xFFFFu;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, IDEMIP_DNS_IO(work_a)->xid);
}

// RFC 1035 sec 2.3.4 size limits: "labels 63 octets or less". A 64 octet label cannot be encoded,
// since sec 4.1.4 spends the two high bits of a length octet on the pointer form.
//
// RFC 1035 sec 2.3.1: "Labels must be 63 characters or less."
// RFC 1035 sec 3.1: "The high order two bits of every length octet must be zero"
// RFC 1034 sec 3.5: "Labels must be 63 characters or less."
void test_query_refuses_a_label_past_sixty_three_octets(void)
{
    static char big[80];
    fill_bytes(big, 'a', 64);
    big[64] = '.';
    EMBED_CALL(proxim.read, ProximusCfg, .dst = big + 65, .at = "com", .size = 4);

    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.name = big;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // 63 is the limit itself, so it is taken.
    big[63] = '.';
    EMBED_CALL(proxim.read, ProximusCfg, .dst = big + 64, .at = "com", .size = 4);
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 3.1: "the total length of a domain name (i.e., label octets and label length octets) is
// restricted to 255 octets or less".
void test_query_refuses_a_name_past_the_wire_limit(void)
{
    // A length octet replaces each separator and the root adds one, so a dotted name of n octets
    // encodes to n + 2. 253 encodes to the limit itself and 254 encodes past it.
    static char big[320];
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.name = big;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;

    fill_bytes(big, 'a', EMBED_SIZEOF(big));
    big[63] = '.';
    big[127] = '.';
    big[191] = '.';

    big[IDEMIP_DNS_NAME_WIRE_MAX - 2u] = '\0'; // 253 octets, encoding to 255
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    IDEMIP_DNS_IO(work_a)->cancel_args.query = IDEMIP_DNS_IO(work_a)->query;
    Dns.cancel(work_a);

    big[IDEMIP_DNS_NAME_WIRE_MAX - 2u] = 'a';
    big[IDEMIP_DNS_NAME_WIRE_MAX - 1u] = '\0'; // 254 octets, encoding to 256
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 2181 sec 11: "The length of any one label is limited to between 1 and 63 octets", so an empty
// interior or leading label is not a name.
void test_query_refuses_an_empty_label(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;

    IDEMIP_DNS_IO(work_a)->query_args.name = "example..com";
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.name = ".example.com";
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.name = "";
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.name = EMBED_NULL;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // A single trailing separator is the root of sec 3.1, so it is taken.
    IDEMIP_DNS_IO(work_a)->query_args.name = "example.com.";
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 3927 sec 1.4: "DNS clients MUST NOT send DNS queries for any name that falls within the "254.169.in-addr.arpa."
// domain."
void test_query_refuses_a_name_of_a_link_local_address(void)
{
    static const struct
    {
        const char *name;
        embed_bool ok;
    } names[] = {
        {"254.169.in-addr.arpa", EMBED_FALSE},
        {"254.169.in-addr.arpa.", EMBED_FALSE},
        {"1.2.254.169.in-addr.arpa", EMBED_FALSE},
        {"1.2.254.169.IN-ADDR.Arpa.", EMBED_FALSE},
        {"1254.169.in-addr.arpa", EMBED_TRUE},
        {"1.2.253.169.in-addr.arpa", EMBED_TRUE},
        {"169.in-addr.arpa", EMBED_TRUE},
        {"a.b.c.d.e.f.g.h.i.j.", EMBED_TRUE},
        {"254.169.in-addr.arpa.example", EMBED_TRUE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(names) / EMBED_SIZEOF(names[0]); i++)
    {
        Dns.clear(work_a);
        bind_ok(work_a, &g_cfg);
        server_at(work_a, 0u, g_v4);
        IDEMIP_DNS_IO(work_a)->query_args.name = names[i].name;
        IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
        IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
        IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)IDEMIP_DNS_PORT;
        Dns.query(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(names[i].ok ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                      names[i].name);
    }
}

// This resolver asks for a host address, so RFC 1035 sec 3.2.2's A and RFC 3596 sec 2.1's AAAA are
// two QTYPEs that it registers, and PTR is the third with its feature.
void test_query_refuses_a_type_it_cannot_ask(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;

    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_TXT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_PTR;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DNS_PTR ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_AAAA;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 5452 sec 5: an attacker gains "if it can force the target resolver to have multiple equivalent
// (identical QNAME, QTYPE, and QCLASS) outstanding queries at any one time to the same authoritative
// server". A second ask therefore lands on the slot already holding it, and the ID stays the one on
// the wire.
void test_query_coalesces_a_question_already_outstanding(void)
{
    embed_u8 first = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);

    IDEMIP_DNS_IO(work_a)->query_args.xid = 0x9999u;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = 0xD000u;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(first, IDEMIP_DNS_IO(work_a)->query, "an equivalent question took a second slot");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)XID, IDEMIP_DNS_IO(work_a)->xid, "the ID on the wire was replaced");
    TEST_ASSERT_EQUAL_UINT16((embed_u16)SPORT, IDEMIP_DNS_IO(work_a)->src_port);

    // The same name for the other type is a different question, so it takes its own slot.
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_AAAA;
    IDEMIP_DNS_IO(work_a)->query_args.xid = 0x9999u;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = 0xD000u;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT8(first, IDEMIP_DNS_IO(work_a)->query);
}

// RFC 1035 sec 2.3.3: "all comparisons between character strings (e.g., labels, domain names, etc.)
// are done in a case-insensitive manner", so a differently cased ask is the same question.
//
// RFC 4343 sec 3: "the uppercase ASCII letters, MUST match the identical value and also match the corresponding value
// in the inclusive range from 0x61 to 0x7A, the lowercase ASCII letters." RFC 4343 sec 3: "A lookup string octet with a
// lowercase ASCII letter value MUST similarly match the identical value and also match the corresponding value in the
// uppercase ASCII letter range."
void test_query_matches_a_held_name_case_insensitively(void)
{
    embed_u8 first = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    IDEMIP_DNS_IO(work_a)->query_args.name = "EXAMPLE.COM";
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(first, IDEMIP_DNS_IO(work_a)->query);
}

// Every slot holds a question, and one frees when a caller cancels it or an exchange completes, so
// this is BUSY: retrying later can succeed. ERR would tell a caller to stop asking for a name.
void test_query_is_busy_when_every_slot_is_taken(void)
{
    static const char *names[] = {"a.example.com", "b.example.com", "c.example.com", "d.example.com",
                                  "e.example.com", "f.example.com", "g.example.com", "h.example.com"};
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;

    for (unsigned i = 0; i < IDEMIP_DNS_QUERIES; i++)
    {
        IDEMIP_DNS_IO(work_a)->query_args.name = names[i];
        Dns.query(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    }
    IDEMIP_DNS_IO(work_a)->query_args.name = names[IDEMIP_DNS_QUERIES];
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);

    // Cancelling one frees it, which is what made the answer BUSY rather than ERR.
    IDEMIP_DNS_IO(work_a)->cancel_args.query = 0u;
    Dns.cancel(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    IDEMIP_DNS_IO(work_a)->query_args.name = names[IDEMIP_DNS_QUERIES];
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// --- build -------------------------------------------------------------------

// RFC 1035 sec 4.1.1 the header and sec 4.1.2 the question, field by field. QDCOUNT is one. ANCOUNT
// and NSCOUNT are zero, since a query carries no records, and ARCOUNT counts the RFC 6891 OPT record.
//
// RFC 1123 sec 6.1.2.2: "if the requestor is only interested in Internet data types, QCLASS=IN MUST be used."
// RFC 1123 sec 6.1.2.3: "Unused fields in a query or response message MUST be zero."
// RFC 1035 sec 2.3: "he must observe these conventions in ALL behavior observed from other hosts."
void test_build_writes_the_header_and_question_the_rfc_prints(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    TEST_ASSERT_EQUAL_UINT(OFF_QTYPE + IDEMIP_DNS_QFIXED_LEN + OPT_TAIL, IDEMIP_DNS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)XID, (embed_u16)((g_out[0] << 8) | g_out[1]));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_DNS_FLAG_RD, (embed_u16)((g_out[2] << 8) | g_out[3]));
    TEST_ASSERT_EQUAL_UINT16(1u, (embed_u16)((g_out[4] << 8) | g_out[5]));
    TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)((g_out[6] << 8) | g_out[7]));
    TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)((g_out[8] << 8) | g_out[9]));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ENABLE_DNS_EDNS, (embed_u16)((g_out[10] << 8) | g_out[11]));

    // QNAME: "a length octet followed by that number of octets", ending at "the zero length octet for
    // the null label of the root".
    TEST_ASSERT_EQUAL_UINT8(7u, g_out[OFF_QNAME]);
    TEST_ASSERT_EQUAL_MEMORY("example", g_out + OFF_QNAME + 1u, 7);
    TEST_ASSERT_EQUAL_UINT8(3u, g_out[OFF_COM]);
    TEST_ASSERT_EQUAL_MEMORY("com", g_out + OFF_COM + 1u, 3);
    TEST_ASSERT_EQUAL_UINT8(0u, g_out[OFF_COM + 4u]);

    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_TYPE_A, (embed_u16)((g_out[OFF_QTYPE] << 8) | g_out[OFF_QTYPE + 1u]));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_CLASS_IN, (embed_u16)((g_out[OFF_QTYPE + 2u] << 8) | g_out[OFF_QTYPE + 3u]));
}

// RFC 1035 sec 4.1.1 RD: "If RD is set, it directs the name server to pursue the query recursively."
// A stub resolver gets no answer without it, and QR must be zero because this is a query.
void test_build_asks_for_recursion_and_is_not_a_response(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    put_on_the_wire(work_a, slot);
    embed_u16 flags = (embed_u16)((g_out[2] << 8) | g_out[3]);
    TEST_ASSERT_TRUE((flags & IDEMIP_DNS_FLAG_RD) != 0u);
    TEST_ASSERT_EQUAL_HEX16(0u, (embed_u16)(flags & IDEMIP_DNS_FLAG_QR));
    TEST_ASSERT_EQUAL_HEX16(0u, (embed_u16)(flags & IDEMIP_DNS_FLAG_OPCODE));
    TEST_ASSERT_EQUAL_HEX16(0u, (embed_u16)(flags & IDEMIP_DNS_FLAG_Z));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_TYPE_AAAA, (embed_u16)((g_out[OFF_QTYPE] << 8) | g_out[OFF_QTYPE + 1u]));
}

// The trailing separator is the root sec 4.1.2's zero octet already stands for, so both spellings
// encode to the same octets.
void test_build_encodes_a_trailing_separator_as_the_root_octet(void)
{
    embed_u8 slot = ask(work_a, "example.com.", IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT(OFF_QTYPE + IDEMIP_DNS_QFIXED_LEN + OPT_TAIL, IDEMIP_DNS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT8(7u, g_out[OFF_QNAME]);
    TEST_ASSERT_EQUAL_UINT8(3u, g_out[OFF_COM]);
    TEST_ASSERT_EQUAL_UINT8(0u, g_out[OFF_COM + 4u]);
}

// A buffer that cannot hold the message is a caller fault the same call will hit again, so it is ERR.
void test_build_refuses_a_buffer_that_cannot_hold_the_question(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;

    IDEMIP_DNS_IO(work_a)->build_args.cap = OFF_QTYPE + IDEMIP_DNS_QFIXED_LEN + OPT_TAIL - 1u;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DNS_IO(work_a)->len);

    IDEMIP_DNS_IO(work_a)->build_args.out = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // One octet more, the size of the message, is enough.
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = OFF_QTYPE + IDEMIP_DNS_QFIXED_LEN + OPT_TAIL;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// An empty server table is BUSY, not ERR: DHCP option 6 or an RFC 8106 RDNSS option can still fill
// it, and reported as ERR the caller would abandon a name it will be able to resolve.
void test_build_is_busy_while_no_server_is_known(void)
{
    bind_ok(work_a, &g_cfg);
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;

    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);

    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 4.2.1 puts the service on "UDP port 53 (decimal)", which is where a question goes when
// a server was given no port of its own.
void test_build_addresses_the_server_on_the_rfc_port(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_PORT, IDEMIP_DNS_IO(work_a)->dst_port);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)SPORT, IDEMIP_DNS_IO(work_a)->src_port);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)XID, IDEMIP_DNS_IO(work_a)->xid);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);
    TEST_ASSERT_FALSE(IDEMIP_DNS_IO(work_a)->ipv6);
}

// build is what puts a question on the wire, so a slot already there, one already answered, and a free
// one are all refused: the sweep is what returns a question to the sendable state.
void test_build_refuses_a_slot_that_is_not_awaiting_the_wire(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a question already sent was sent again");

    IDEMIP_DNS_IO(work_a)->build_args.query = (embed_u8)(IDEMIP_DNS_QUERIES - 1u);
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a free slot was sent");

    IDEMIP_DNS_IO(work_a)->build_args.query = (embed_u8)IDEMIP_DNS_QUERIES;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// --- RFC 5452 sec 9.1, the match rules ---------------------------------------

// "A resolver implementation MUST match responses to all of the following attributes of the query ...
// Query ID". A mismatch "MUST be considered invalid", and the question stays outstanding.
void test_a_response_with_another_id_is_invalid(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ID, (embed_u16)(XID + 1u));
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "a forged ID reached the cache");

    // The real ID is still accepted, so the forgery did not retire the question.
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ID, (embed_u16)XID);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// "Destination address against query source address". A host with two addresses on the interface
// asks from one of them; a response addressed to the other answers no question this host asked.
void test_a_response_to_another_local_address_is_invalid(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire_from(work_a, slot, g_local_a);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_to(work_a, len, g_v4, IDEMIP_DNS_PORT, SPORT, g_local_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status,
                                  "a response to another local address reached the cache");

    // The address the question left from is still accepted, so the forgery did not retire it.
    deliver_to(work_a, len, g_v4, IDEMIP_DNS_PORT, SPORT, g_local_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// A caller that names no source address at build time leaves the question with none recorded, and
// the other five attributes still decide. The comparison is skipped rather than failed.
void test_a_question_with_no_recorded_source_matches_on_the_rest(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_to(work_a, len, g_v4, IDEMIP_DNS_PORT, SPORT, g_local_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// "Destination port against query source port". The port the question left from is the second half of
// the RFC 5452 sec 9.2 ID space, so a response to any other port is invalid.
void test_a_response_to_another_port_is_invalid(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    deliver(work_a, len, g_v4, IDEMIP_DNS_PORT, (embed_u16)(SPORT + 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "a response to another port was cached");

    deliver(work_a, len, g_v4, IDEMIP_DNS_PORT, (embed_u16)SPORT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 5452: "Source address against query destination address", and the source port has to be the port the
// question was sent to (RFC 1035 sec 4.2.1).
void test_a_response_from_another_address_or_port_is_invalid(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    deliver(work_a, len, g_v4_other, IDEMIP_DNS_PORT, (embed_u16)SPORT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    deliver(work_a, len, g_v4, 5353u, (embed_u16)SPORT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);

    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// "Query name". The echoed sec 4.1.2 QNAME has to be the one asked about.
void test_a_response_echoing_another_name_is_invalid(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response("example.net", IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // One label longer, so the walk has to compare the whole name and not a prefix of it.
    len = good_response("www.example.com", IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // The same name in another case is the same name (sec 2.3.3).
    len = good_response("EXAMPLE.COM", IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
}

// "Query class and type".
void test_a_response_echoing_another_class_or_type_is_invalid(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    (void)w16(g_msg, OFF_QTYPE, (embed_u16)IDEMIP_DNS_TYPE_AAAA);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    (void)w16(g_msg, OFF_QTYPE, (embed_u16)IDEMIP_DNS_TYPE_A);
    (void)w16(g_msg, OFF_QTYPE + 2u, 3u); // CH, not IN
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    (void)w16(g_msg, OFF_QTYPE + 2u, (embed_u16)IDEMIP_DNS_CLASS_IN);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 4.1.1 QR: "whether this message is a query (0), or a response (1)". A query arriving on
// a resolver's port is not an answer to anything.
void test_a_message_that_is_not_a_response_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS, IDEMIP_DNS_FLAG_RD);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // A non-zero sec 4.1.1 Opcode is not a standard query's answer either.
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | (embed_u16)(1u << IDEMIP_DNS_OPCODE_SHIFT)));
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// One question was asked, so QDCOUNT has to be one: a response echoing none or several is not the
// answer to it.
void test_a_response_with_another_question_count_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_QDCOUNT, 0u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_QDCOUNT, 2u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 4.2.1: "Messages carried by UDP are restricted to 512 bytes", and the shortest response
// is a header, a root QNAME and its sec 4.1.2 fixed fields. The question here carries no OPT record.
void test_a_message_outside_the_rfc_length_bounds_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    drop_opt(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    deliver_ok(work_a, IDEMIP_DNS_HDR_LEN + IDEMIP_DNS_QFIXED_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    deliver_ok(work_a, IDEMIP_DNS_MSG_MAX + 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->input_args.msg = g_msg;
    IDEMIP_DNS_IO(work_a)->input_args.len = len;
    IDEMIP_DNS_IO(work_a)->input_args.src = EMBED_NULL;
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// A question that has not been sent has no ID on the wire to match, so a response arriving before the
// build cannot be its answer.
void test_a_response_to_a_question_not_yet_sent_is_refused(void)
{
    (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// --- RFC 1035 sec 4.1.4, message compression ---------------------------------

// The figure prints "1  1|                20" as a pointer to the name at 20, so a record's owner
// written as a pointer at the echoed QNAME is that name.
//
// RFC 1035 sec 4.1.4: "the label must begin with two zero bits because labels are restricted to 63 octets or less."
void test_a_pointer_at_the_question_name_is_followed(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DNS_LABEL_PTR, g_msg[OFF_AN]);
    TEST_ASSERT_EQUAL_HEX8(OFF_QNAME, g_msg[OFF_AN + 1u]);

    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
    TEST_ASSERT_EQUAL_UINT32(300u, IDEMIP_DNS_IO(work_a)->ttl_s);
}

// The figure's FOO.F.ISI.ARPA at offset 40 "uses a pointer to concatenate a label for FOO to the
// previously defined F.ISI.ARPA", so a label sequence ending in a pointer is the whole name. Here the
// question is www.example.com and the owner is the label "www" followed by a pointer at the
// "example.com" inside the echoed QNAME.
void test_a_label_sequence_ending_in_a_pointer_concatenates(void)
{
    embed_u8 slot = ask(work_a, "www.example.com", IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    // "www.example.com" at 12: 03 w w w at 12, 07 e..e at 16, 03 c o m at 24, 00 at 28.
    mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD), 1u, 1u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, "www.example.com");
    TEST_ASSERT_EQUAL_UINT(29u, at);
    TEST_ASSERT_EQUAL_UINT8(7u, g_msg[16]); // the "example" length octet the pointer will name
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);

    g_msg[at++] = 3u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_msg + at, .at = "www", .size = 3);
    at += 3u;
    at = wptr(g_msg, at, 16u);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 120u, g_ans4, 4u);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
    TEST_ASSERT_EQUAL_UINT32(120u, IDEMIP_DNS_IO(work_a)->ttl_s);
}

// The figure defines ARPA at 64 "using a pointer to the ARPA component of the name F.ISI.ARPA at 20",
// so a pointer at an interior label yields that suffix. Here a CNAME whose owner is the echoed QNAME
// names the "com" label inside it, and the A record whose owner is that same interior label answers.
void test_a_pointer_at_an_interior_label_yields_that_suffix(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD), 1u, 2u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    TEST_ASSERT_EQUAL_UINT8(3u, g_msg[OFF_COM]); // the "com" length octet
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);

    // sec 3.3.1: a CNAME's RDATA is one domain name, written here as a pointer at "com".
    at = wptr(g_msg, at, (embed_u16)OFF_QNAME);
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_CNAME);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);
    at = w32(g_msg, at, 60u);
    at = w16(g_msg, at, 2u);
    at = wptr(g_msg, at, (embed_u16)OFF_COM);

    at = wptr(g_msg, at, (embed_u16)OFF_COM);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 90u, g_ans4, 4u);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);

    // The answer is held under the name the caller asked about, not under the alias target.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
}

// sec 4.1.4 puts a pointer at "a prior occurance of the same name", so a pointer at itself is not one.
// The walk has to end rather than chase it, and the record it named cannot become an answer.
void test_a_pointer_at_itself_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)wptr(g_msg, OFF_AN, (embed_u16)OFF_AN);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_DNS_IO(work_a)->ttl_s, "a self naming owner produced an answer");

    // No address is cached for the name. RFC 1123 sec 6.1.3.3 (4) does cache the negative outcome,
    // so the lookup is answered from that entry rather than left outstanding.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a self naming owner reached the cache");
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->addr[0]);
}

// A pointer at a higher offset is not "a prior occurance" either, and a pair of them pointing at each
// other is the loop a malicious response is built from.
void test_a_forward_pointer_and_a_pointer_ring_are_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    // The ring in the echoed question first, where a match failure has to leave the question alone.
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)wptr(g_msg, OFF_QNAME, (embed_u16)(OFF_QNAME + 2u));
    (void)wptr(g_msg, OFF_QNAME + 2u, (embed_u16)OFF_QNAME);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // The question is untouched, so the real answer is still accepted.
    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    Dns.flush(work_a);

    // Now the ring in a record's owner: it names a higher offset, and that offset names it back.
    slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)wptr(g_msg, OFF_AN, (embed_u16)(len + 4u));
    (void)wptr(g_msg, len + 4u, (embed_u16)OFF_AN);
    deliver_ok(work_a, len + 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a pointer ring reached the cache");
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->addr[0]);
}

// sec 4.1.4: "The 10 and 01 combinations are reserved for future use", so a length octet with one high
// bit set is neither a label nor a pointer.
void test_a_reserved_length_octet_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    g_msg[OFF_QNAME] = 0x40u;
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    g_msg[OFF_QNAME] = 0x80u;
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// A name whose labels run past the message is not a name, and the walk must not read past the length
// the caller gave.
void test_a_name_running_past_the_message_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    g_msg[OFF_COM] = 63u; // "com" claims sixty three octets, and the message has three
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// --- RFC 1035 sec 4.1.4, the encodings that are not names --------------------

// A response whose question this client did not ask is not its answer, so a name the walk cannot read
// in the question only costs that slot its match. The encodings below are put on the ANSWER's owner
// instead, where the walk has already agreed the question is the right one: the record is the thing
// refused, and nothing is cached for the name that was asked.
static void owner_is_unreadable_after_deliver(embed_u8 *w, const char *why)
{
    look(w, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(w)->status, why);
}

static void owner_is_unreadable(embed_u8 *w, const char *why)
{
    deliver_ok(w, (embed_word)OFF_AN + 2u + (embed_word)IDEMIP_DNS_RR_FIXED_LEN + 4u);
    look(w, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(w)->status, why);
}

// sec 4.1.4 gives the length octet two forms. Of a pointer: "The first two bits are ones. This
// allows a pointer to be distinguished from a label, since the label must begin with two zero bits
// because labels are restricted to 63 octets or less. (The 10 and 01 combinations are reserved for
// future use.)" A length octet carrying one of those two is not something this walk can step over, so
// the record it owns is not an answer.
void test_a_reserved_label_length_form_is_refused(void)
{
    static const embed_u8 reserved[2] = {0x40u, 0x80u}; // the 01 and the 10 forms
    for (int i = 0; i < 2; i++)
    {
        Dns.clear(work_a);
        embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
        put_on_the_wire(work_a, slot);
        (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
        g_msg[OFF_AN] = reserved[i];
        owner_is_unreadable(work_a, "sec 4.1.4 reserves the 01 and 10 length forms");
    }
}

// sec 4.1.4's pointer exists so "an entire domain name or a list of labels at the end of a domain name
// is replaced with a pointer to a prior occurance of the same name". Prior is the whole of it: a
// pointer at its own offset or at anything after it is a loop, and the offset falling on every hop is
// what makes that decidable in one pass.
void test_a_pointer_that_does_not_go_backwards_is_refused(void)
{
    static const embed_u16 targets[2] = {(embed_u16)OFF_AN, (embed_u16)(OFF_AN + 4u)};
    for (int i = 0; i < 2; i++)
    {
        Dns.clear(work_a);
        embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
        put_on_the_wire(work_a, slot);
        (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
        (void)wptr(g_msg, OFF_AN, targets[i]); // pointed at itself, and past itself
        owner_is_unreadable(work_a, "a pointer that does not go backwards is a loop");
    }
}

// sec 3.1 bounds a name at 255 octets counting "label octets and label length octets", and the root's
// own length octet is one of them. A chain of 63-octet labels passes that bound before it ends, and an
// owner that long is not one this walk will read to the end of.
void test_an_owner_longer_than_the_wire_bound_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    embed_word at = OFF_AN;
    for (int label = 0; label < 5; label++) // 5 * 64 = 320 octets, past sec 3.1's 255
    {
        g_msg[at++] = (embed_u8)IDEMIP_DNS_LABEL_MAX;
        fill_bytes(g_msg + at, 'a', (embed_word)IDEMIP_DNS_LABEL_MAX);
        at += (embed_word)IDEMIP_DNS_LABEL_MAX;
    }
    g_msg[at++] = 0u;
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_ans4, 4u);

    deliver_ok(work_a, at);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status,
                                  "sec 3.1 bounds a name at 255 octets on the wire");
}

// An owner whose labels run past the message is not a name either, and the walk must not read past the
// length the caller gave.
void test_an_owner_running_past_the_message_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    g_msg[OFF_AN] = (embed_u8)IDEMIP_DNS_LABEL_MAX; // claims sixty three octets the message has not got
    owner_is_unreadable(work_a, "an owner running past the message was read anyway");
}

// A pointer is two octets, and one whose second octet is not in the message is not a pointer. The
// question still reads, so the response is taken; the record whose owner is half a pointer is not.
void test_an_owner_that_is_half_a_pointer_is_refused(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    g_msg[OFF_AN] = IDEMIP_DNS_LABEL_PTR;

    deliver_ok(work_a, (embed_word)OFF_AN + 1u); // the message ends on the pointer's first octet
    owner_is_unreadable_after_deliver(work_a, "half a pointer was read as a whole one");
}

// --- RFC 5452 sec 6, in-domain records ---------------------------------------

// "One very simple way to achieve this is to only accept data if it is part of the domain for which the
// query was intended", so a record whose owner is a name nobody asked about is not the answer.
void test_a_record_owned_by_another_name_is_not_an_answer(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD), 1u, 1u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);
    at = wname(g_msg, at, "attacker.example.net"); // the owner, in full rather than as a pointer
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_ans4, 4u);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "an out of domain record was cached for the queried name");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_DNS_IO(work_a)->addr[0], "the attacker's address was handed back");
}

// RFC 1035 sec 3.2.4 gives the class its own field, so a record of the right type in another class is
// not the answer either.
void test_a_record_of_another_class_is_not_an_answer(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, OFF_AN + 2u + IDEMIP_DNS_RR_OFF_CLASS, 3u); // CH
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->addr[0]);
}

// RFC 1035 sec 3.4.1 gives an A record four octets of RDATA and RFC 3596 sec 2.2 gives an AAAA sixteen,
// so a record of the right type carrying another RDLENGTH is not an address.
void test_a_record_of_the_wrong_rdlength_is_not_an_answer(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans6, 16u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->addr[0]);
}

// A count larger than the section holds must not carry the walk past the message. A question with an
// OPT record cannot find the RFC 6891 sec 6.1.3 EXTENDED-RCODE behind it. A question without one has a
// message that cannot be read to its end, too. So the response changes no question.
void test_an_ancount_past_the_message_reads_nothing_past_it(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_word len = 0u;
#if IDEMIP_ENABLE_DNS_EDNS
    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ANCOUNT, 40u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
#endif

    drop_opt(work_a, slot);
    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ANCOUNT, 40u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "the question goes on");
}

// --- the answer, and the TTLs ------------------------------------------------

// RFC 1035 sec 3.4.1: an A record's RDATA "is a 4 octet ARPA Internet address", and sec 4.1.3's TTL is
// the seconds it may be cached for.
void test_an_a_answer_is_four_octets_with_its_ttl(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 3600u, g_ans4, 4u);
    deliver_ok(work_a, len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_TYPE_A, IDEMIP_DNS_IO(work_a)->type);
    TEST_ASSERT_FALSE(IDEMIP_DNS_IO(work_a)->ipv6);
    TEST_ASSERT_EQUAL_UINT32(3600u, IDEMIP_DNS_IO(work_a)->ttl_s);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_DNS_IO(work_a)->answers);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->rcode);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
}

// RFC 3596 sec 2.2: "A 128 bit IPv6 address is encoded in the data portion of an AAAA resource record",
// and sec 2.1 gives the type the value 28.
//
// RFC 8504 sec 7: "All nodes SHOULD implement stub-resolver [RFC1034] functionality, as in Section 5.3.1 of [RFC1034],
// with support for:"
void test_an_aaaa_answer_is_sixteen_octets(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_AAAA, 1800u, g_ans6, 16u);
    deliver_ok(work_a, len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans6, IDEMIP_DNS_IO(work_a)->addr, IDEMIP_DNS_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_TYPE_AAAA, IDEMIP_DNS_IO(work_a)->type);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->ipv6);

    look(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans6, IDEMIP_DNS_IO(work_a)->addr, IDEMIP_DNS_ADDR_LEN);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->ipv6);
}

// RFC 1035 sec 4.1.3: "Zero values are interpreted to mean that the RR can only be used for the
// transaction in progress, and should not be cached", so the address is reported and no slot is taken.
//
// RFC 1123 sec 6.1.2.1: "All DNS name servers and resolvers MUST properly handle RRs with a zero TTL: return the RR to
// the client but do not cache it."
void test_a_zero_ttl_answer_is_reported_and_not_cached(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 0u, g_ans4, 4u);
    deliver_ok(work_a, len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DNS_IO(work_a)->ttl_s);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status, "the transaction has its answer");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DNS_IO(work_a)->ttl_s);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "a zero TTL answer was cached");
}

// RFC 2181 sec 8: "Implementations should treat TTL values received with the most significant bit set
// as if the entire value received was zero." A clamp to the upper bound would break this.
void test_a_ttl_with_the_sign_bit_set_is_taken_as_zero(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 0x80000001u, g_ans4, 4u);
    deliver_ok(work_a, len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_DNS_IO(work_a)->ttl_s, "a signed TTL was held rather than zeroed");
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "one lookup has the answer");
}

// RFC 2181 sec 8: "Implementations are always free to place an upper bound on any TTL received, and
// treat any larger values as if they were that upper bound."
void test_a_ttl_past_the_ceiling_becomes_the_ceiling(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_TTL_MAX_S + 1000u, g_ans4, 4u);
    deliver_ok(work_a, len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DNS_TTL_MAX_S, IDEMIP_DNS_IO(work_a)->ttl_s);
}

// A response with @p count addresses, the last octet of each one its place.
static embed_word addresses(embed_u16 type, embed_u32 ttl, unsigned count)
{
    static embed_u8 message[1024];
    const embed_word rdlen = (type == IDEMIP_DNS_TYPE_AAAA) ? 16u : 4u;
    embed_u8 rdata[16];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rdata, .src = g_ans6, .bytes = EMBED_SIZEOF(rdata));
    // Explicit cast narrows the count, which is 20 at most.
    mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD), 1u, (embed_u16)count);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    at = w16(g_msg, at, type);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message, .src = g_msg, .bytes = at);
    for (unsigned i = 0u; i < count; i++)
    {
        rdata[rdlen - 1u] = (embed_u8)i;
        at = wptr(message, at, (embed_u16)OFF_QNAME);
        at = wrr(message, at, type, IDEMIP_DNS_CLASS_IN, ttl, rdata, rdlen);
    }
    IDEMIP_DNS_IO(work_a)->input_args = (DnsInputArgs){
        .msg = message, .len = at, .src = g_v4, .src_port = IDEMIP_DNS_PORT, .dst_port = (embed_u16)SPORT};
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    return rdlen;
}

// The first @p count addresses of a lookup, in the order of the response.
static void expect_addresses(embed_u16 type, embed_word rdlen, embed_u8 count, embed_bool more)
{
    look(work_a, NAME, type);
    const DnsIo *const io = IDEMIP_DNS_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8(count, io->count);
    TEST_ASSERT_EQUAL_INT(more, io->more);
    for (embed_u8 i = 0u; i < count; i++)
    {
        const embed_u8 *const row = io->addrs + ((embed_word)i * IDEMIP_DNS_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_ans6, row, rdlen - 1u);
        TEST_ASSERT_EQUAL_UINT8(i, row[rdlen - 1u]);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(io->addrs, io->addr, IDEMIP_DNS_ADDR_LEN);
}

// RFC 1123 sec 6.1.4.2 has a request for "all information of a specific type and class associated with a specific
// name". The cache has each address of the name, and so has an answer of one transaction.
//
// RFC 1123 sec 6.1.4.2: "the basic interface MUST support a request for all information of a specific type and class
// associated with a specific name,"
void test_a_lookup_gives_each_address_of_the_name(void)
{
    static const embed_u16 types[] = {IDEMIP_DNS_TYPE_A, IDEMIP_DNS_TYPE_AAAA};
    for (embed_word t = 0u; t < EMBED_SIZEOF(types) / EMBED_SIZEOF(types[0]); t++)
    {
        for (embed_u32 ttl = 0u; ttl <= 300u; ttl += 300u)
        {
            Dns.clear(work_a);
            put_on_the_wire(work_a, ask(work_a, NAME, types[t]));
            const embed_word rdlen = addresses(types[t], ttl, IDEMIP_DNS_ADDRESSES);
            expect_addresses(types[t], rdlen, IDEMIP_DNS_ADDRESSES, EMBED_FALSE);

            // The caller knows that a name has more addresses than the table has room for.
            Dns.clear(work_a);
            put_on_the_wire(work_a, ask(work_a, NAME, types[t]));
            (void)addresses(types[t], ttl, IDEMIP_DNS_ADDRESSES + 1u);
            expect_addresses(types[t], rdlen, IDEMIP_DNS_ADDRESSES, EMBED_TRUE);
        }
    }
    look(work_a, "other.example", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_NULL(IDEMIP_DNS_IO(work_a)->addrs);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->count);
}

// RFC 2181 sec 5.2: on an RRSet with differing TTLs "the client should treat the RRs for all purposes
// as if all TTLs in the RRSet had been set to the value of the lowest TTL in the RRSet."
void test_the_lowest_ttl_of_an_rrset_is_the_one_held(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    static const embed_u8 second[4] = {192u, 0u, 2u, 11u};
    static const embed_u8 third[4] = {192u, 0u, 2u, 12u};
    mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD), 1u, 3u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);
    at = wptr(g_msg, at, (embed_u16)OFF_QNAME);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 900u, g_ans4, 4u);
    at = wptr(g_msg, at, (embed_u16)OFF_QNAME);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 30u, second, 4u);
    at = wptr(g_msg, at, (embed_u16)OFF_QNAME);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 600u, third, 4u);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(30u, IDEMIP_DNS_IO(work_a)->ttl_s, "an RRSet was held past its lowest TTL");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
}

// RFC 1035 sec 4.1.3 measures the TTL in seconds, and the deadline it becomes is in milliseconds, so
// the answer stands one second before its TTL and is gone one second after it.
//
// RFC 1123 sec 6.1.3.1: "Stub resolvers MAY implement caching if they choose, but if so, MUST timeout cached
// information."
void test_an_answer_expires_at_its_ttl(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 10u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    run_tick(work_a, 9000u);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(10u, IDEMIP_DNS_IO(work_a)->ttl_s);

    run_tick(work_a, 10001u);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "an answer outlived its TTL");
}

// RFC 2181 sec 5.4: "Servers must never merge RRs from a response with RRs in their cache to form an
// RRSet ... the server must either ignore the RRs in the response, or discard the entire RRSet
// currently in the cache". A second answer for the same name and type replaces the held one.
void test_a_second_answer_replaces_the_cached_one_rather_than_joining_it(void)
{
    static const embed_u8 later[4] = {192u, 0u, 2u, 99u};
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    // The exchange finished, so the same ask is a fresh question on the same slot.
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = 0x4321u;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = 0xC001u;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
    put_on_the_wire(work_a, slot);

    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, later, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ID, 0x4321u);
    deliver(work_a, len, g_v4, IDEMIP_DNS_PORT, 0xC001u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(later, IDEMIP_DNS_IO(work_a)->addr, 4, "the cache kept the older RRSet");

    // One slot, not two: the answer for the other type is still absent.
    look(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
}

// A cached answer is matched case insensitively (sec 2.3.3), and only for the type it was given.
//
// RFC 1035 sec 3.1: "Name servers and resolvers must compare labels in a case-insensitive manner (i.e., A=a), assuming
// ASCII with zero parity."
// RFC 4213 sec 2.2: "DNS resolver libraries on IPv6/IPv4 nodes MUST be capable of handling both AAAA and A records."
// RFC 4213 sec 2.2: "The applications SHOULD be able to specify whether they want IPv4, IPv6, or both records
// [RFC3493]."
void test_lookup_matches_the_name_case_insensitively_and_the_type_exactly(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);

    look(work_a, "ExAmPlE.CoM", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);

    look(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, "example.co", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "a prefix of the held name matched");

    look(work_a, "www.example.com", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
}

// Sec 3.1: "Non-alphabetic codes must match exactly." The code before A and the one after Z have no other case. Sec
// 2.3.3 has the question go out in the case that the caller gave.
//
// RFC 1035 sec 2.3.3: "Loss of case sensitive data must be minimized."
// RFC 1035 sec 3.1: "Non-alphabetic codes must match exactly."
//
// RFC 4343 sec 4: "case MUST be preserved on output and preserved when convenient on input."
void test_a_name_keeps_its_case_and_no_other_code_has_one(void)
{
    static const char *const other[] = {"a`Z{.com", "a@Z[.com", "A@z[.COM"};
    const embed_u8 slot = ask(work_a, "a@Z[.com", IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_MEMORY("a@Z[", g_out + OFF_QNAME + 1u, 4);
    for (embed_word i = 0u; i < EMBED_SIZEOF(other) / EMBED_SIZEOF(other[0]); i++)
    {
        look(work_a, other[i], IDEMIP_DNS_TYPE_A);
        TEST_ASSERT_EQUAL_UINT8((i == 0u) ? IDEMIP_DNS_QUERIES : slot, IDEMIP_DNS_IO(work_a)->query);
    }
}

// A name nobody has asked about is BUSY with no question named, and one being worked on is BUSY with
// its slot named, which is how a caller tells the two apart.
//
// RFC 1035 sec 7.1: "This structure keeps track of the state of a request if it must wait for answers from foreign name
// servers."
void test_lookup_names_the_question_working_on_the_name(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);

    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);

    look(work_a, EMBED_NULL, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

static IdemIpStatus looks_past_the_cache(void)
{
    IDEMIP_DNS_IO(work_a)->lookup_args.fresh = EMBED_TRUE;
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    IDEMIP_DNS_IO(work_a)->lookup_args.fresh = EMBED_FALSE;
    return IDEMIP_DNS_IO(work_a)->status;
}

static embed_u8 asks_again(void)
{
    IDEMIP_DNS_IO(work_a)->query_args =
        (DnsQueryArgs){.name = NAME, .type = IDEMIP_DNS_TYPE_A, .xid = (embed_u16)XID, .src_port = (embed_u16)SPORT};
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    put_on_the_wire(work_a, IDEMIP_DNS_IO(work_a)->query);
    return IDEMIP_DNS_IO(work_a)->query;
}

// A caller that needs a new answer looks past an address in the cache. It has the result of its own question, and each
// other caller has the address of the cache until then.
void test_a_fresh_lookup_looks_past_an_address_in_the_cache(void)
{
    static const embed_u8 later[4] = {192u, 0u, 2u, 99u};
    put_on_the_wire(work_a, ask(work_a, NAME, IDEMIP_DNS_TYPE_A));
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, looks_past_the_cache(), "the question has its end");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, looks_past_the_cache());
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->count);

    const embed_u8 slot = asks_again();
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, looks_past_the_cache());
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);

    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, later, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, looks_past_the_cache());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(later, IDEMIP_DNS_IO(work_a)->addr, 4);
}

// An answer with no time to live, and one with no record, are the results of the question. The address in the cache is
// not.
void test_a_fresh_lookup_has_the_result_of_its_question_alone(void)
{
    static const embed_u8 later[4] = {192u, 0u, 2u, 99u};
    put_on_the_wire(work_a, ask(work_a, NAME, IDEMIP_DNS_TYPE_A));
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, looks_past_the_cache());
    (void)asks_again();
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 0u, later, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, looks_past_the_cache());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(later, IDEMIP_DNS_IO(work_a)->addr, 4);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DNS_IO(work_a)->ttl_s);

    (void)asks_again();
    const embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, later, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ANCOUNT, 0u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_past_the_cache());
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// A name that does not exist stays so for its time, and a failure does too (RFC 9520 sec 3.2). A fresh lookup does not
// end the one or the other.
void test_a_fresh_lookup_keeps_to_the_time_of_a_name_error(void)
{
    put_on_the_wire(work_a, ask(work_a, NAME, IDEMIP_DNS_TYPE_A));
    const embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS, (embed_u16)(0x8180u | IDEMIP_DNS_RCODE_NAME_ERR));
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_past_the_cache());
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_RCODE_NAME_ERR, IDEMIP_DNS_IO(work_a)->rcode);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_past_the_cache());
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DNS_NEG_TTL_S, IDEMIP_DNS_IO(work_a)->ttl_s);
}

// flush empties the answers, so a name that was cached goes back to BUSY.
void test_flush_drops_a_cached_answer(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    Dns.flush(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
}

// --- the RCODEs and TC -------------------------------------------------------

// RFC 1035 sec 4.1.1 RCODE 3 is a "Name Error ... this code signifies that the domain name referenced
// in the query does not exist", and is "Meaningful only for responses from an authoritative name
// server", so a stub resolver has nowhere better to ask and the question is retired.
//
// RFC 1123 sec 6.1.3.3: "All DNS name servers and resolvers SHOULD cache negative responses that indicate the specified
// name, or data of the specified type, does not exist"
void test_a_name_error_retires_the_question(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    server_at(work_a, 1u, g_v4_other);
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_RCODE_NAME_ERR));
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_RCODE_NAME_ERR, IDEMIP_DNS_IO(work_a)->rcode);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DNS_IO(work_a)->answers);

    // Retired, so there is nothing left to put on the wire even with a second server to hand.
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // RFC 1123 sec 6.1.3.3 (4) caches the Name Error, so the lookup is answered from that entry and
    // a repeat of the same question does not go on the wire again.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_RCODE_NAME_ERR, IDEMIP_DNS_IO(work_a)->rcode);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_DNS_NEG_TTL_S, IDEMIP_DNS_IO(work_a)->ttl_s);
}

// RFC 1035 sec 4.1.1 RCODE 2 is a "Server failure - The name server was unable to process this query
// due to a problem with the name server", so sec 4.2.1's "The client should try other servers" applies
// and the question goes back on the wire addressed to the other one.
void test_a_server_failure_moves_the_question_to_the_other_server(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    server_at(work_a, 1u, g_v4_other);
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_RCODE_SERVER_FAIL));
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_RCODE_SERVER_FAIL, IDEMIP_DNS_IO(work_a)->rcode);

    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(g_v4_other, IDEMIP_DNS_IO(work_a)->dst, 4,
                                          "a failing server was asked again before the other one");
}

// --- DNS over TCP (RFC 7766) --------------------------------------------------

// The octets a TCP connection delivers: RFC 1035 sec 4.2.2's "two byte length field which gives the
// message length, excluding the two byte length field", then the message in g_msg.
static embed_u8 g_tcp[2u + EMBED_SIZEOF(g_msg) + 8u];

static embed_word frame_tcp(embed_word msg_len)
{
    (void)w16(g_tcp, 0u, (embed_u16)msg_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_tcp + 2u, .at = g_msg, .size = msg_len);
    return 2u + msg_len;
}

// A TCP connection to the server in g_v4 delivers len octets of g_tcp. The local port is the
// connection's and not the question's, so it is one the question never named.
static void deliver_tcp(embed_u8 *w, embed_word len)
{
    IDEMIP_DNS_IO(w)->input_args = (DnsInputArgs){
        .msg = g_tcp, .len = len, .src = g_v4, .src_port = IDEMIP_DNS_PORT, .dst_port = 0x1111u, .tcp = EMBED_TRUE};
    IDEMIP_DNS_IO(w)->now_ms = g_now_ms;
    Dns.input(w);
    IDEMIP_DNS_IO(w)->input_args.tcp = EMBED_FALSE;
}

// A TC response over UDP to the question about NAME.
static void truncate_it(embed_u8 *w)
{
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_FLAG_TC));
    deliver_ok(w, len);
}

// RFC 2181 sec 9: "When a DNS client receives a reply with TC set, it should ignore that response, and
// query again, using a mechanism, such as a TCP connection, that will permit larger replies." RFC 1123
// sec 6.1.3.2: "If the Answer section of the response is truncated and if the requester supports TCP,
// it SHOULD try the query again using TCP." RFC 7766 sec 5 makes TCP a MUST for a stub resolver.
//
// RFC 1123 sec 6.1.3.2: "Truncated responses MUST NOT be saved (cached) and later used in such a way that the fact that
// they are truncated is lost."
void test_a_truncated_response_moves_the_question_to_tcp(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_DNS_IO(work_a)->tcp, "RFC 1123 sec 6.1.3.2 sends a UDP query first");
    const embed_word udp_len = IDEMIP_DNS_IO(work_a)->len;
    embed_u8 udp[64];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = udp, .at = g_out, .size = udp_len);

    truncate_it(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DNS_IO(work_a)->answers);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "a truncated response was cached");

    // The same question again, behind the sec 4.2.2 length field, in the one buffer RFC 7766 sec 8 asks
    // for, to the same server on its port.
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->tcp);
    TEST_ASSERT_EQUAL_UINT(2u + udp_len, IDEMIP_DNS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT16(udp_len, (embed_u16)((g_out[0] << 8) | g_out[1]));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(udp, g_out + 2u, udp_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_PORT, IDEMIP_DNS_IO(work_a)->dst_port);

    // A datagram now answers nothing: the question waits on the connection.
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a UDP reply answered a TCP question");

    // RFC 7766 sec 7: the match is on "the Message ID" and "the QNAME, QCLASS, and QTYPE fields", on the
    // connection to the server. The local port of the connection is not the question's.
    deliver_tcp(work_a, frame_tcp(len));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->tcp);
    TEST_ASSERT_EQUAL_UINT(2u + len, IDEMIP_DNS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 4.2.2: the length field "allows the low-level processing to assemble a complete message
// before beginning to parse it". Octets short of it are BUSY. Once whole, len reports the octets the
// message took, so the caller steps to the next one RFC 7766 sec 6.2.1.1 lets the server pipeline.
void test_tcp_input_waits_for_the_whole_message_and_reports_what_it_took(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    truncate_it(work_a);
    put_on_the_wire(work_a, slot);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    const embed_word whole = frame_tcp(len);
    deliver_tcp(work_a, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "half a length field was parsed");
    deliver_tcp(work_a, (embed_word)(whole - 1u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "a message short one octet was parsed");
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DNS_IO(work_a)->len);

    // The whole message, with the first octets of the next behind it.
    deliver_tcp(work_a, whole + 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(whole, IDEMIP_DNS_IO(work_a)->len);

    // A message too short to be a response is refused, and still reports its octets.
    (void)w16(g_tcp, 0u, 5u);
    deliver_tcp(work_a, 7u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(7u, IDEMIP_DNS_IO(work_a)->len);
}

// RFC 1035 sec 4.2.1 restricts a UDP message to 512 octets. RFC 2181 sec 9 says that TCP "will permit larger
// replies". A response past 512 is taken over TCP.
void test_a_tcp_response_may_be_larger_than_512_octets(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    truncate_it(work_a);
    put_on_the_wire(work_a, slot);

    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    const embed_word big = EMBED_SIZEOF(g_msg);
    TEST_ASSERT_TRUE(big > IDEMIP_DNS_MSG_MAX);
    deliver_tcp(work_a, frame_tcp(big));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status, "a 600-octet TCP response was refused");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
}

// A TCP message has room for any RRSet, so TC on one is a fault of the server, and RFC 1035 sec 4.2.1
// asks a resolver to "try other servers and server addresses before repeating a query to a specific
// address of a server". The question stays on TCP. A buffer short of the length field is ERR.
void test_a_truncated_response_over_tcp_moves_to_the_next_server(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    server_at(work_a, 1u, g_v4_other);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);
    truncate_it(work_a);
    put_on_the_wire(work_a, slot);
    const embed_word framed = IDEMIP_DNS_IO(work_a)->len;

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_FLAG_TC));
    deliver_tcp(work_a, frame_tcp(len));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = (embed_word)(framed - 1u);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a buffer short of the frame took it");

    put_on_the_wire(work_a, slot);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->tcp);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(g_v4_other, IDEMIP_DNS_IO(work_a)->dst, 4,
                                          "a server that truncated over TCP was asked again first");
}

// A response with no record of the type asked for is a definitive negative, so the exchange is over and
// nothing is cached.
void test_a_response_with_no_record_of_the_type_retires_the_question(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD), 1u, 0u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DNS_IO(work_a)->answers);
    // Nothing is cached from this path: a response whose records were refused lands here too, so a
    // negative taken from it would let a forgery hold the name down for the whole negative TTL.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "the question has its end");
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DNS_IO(work_a)->rcode);
    TEST_ASSERT_FALSE(IDEMIP_DNS_IO(work_a)->failed);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
}

// A question that has its end holds no slot after its lookup, so the table does not fill with answers that were read.
void test_a_lookup_gives_the_slot_of_an_answer_back(void)
{
    static const char *const names[] = {"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"};
    for (embed_word i = 0u; i < EMBED_SIZEOF(names) / EMBED_SIZEOF(names[0]); i++)
    {
        const embed_u8 slot = ask(work_a, names[i], IDEMIP_DNS_TYPE_A);
        put_on_the_wire(work_a, slot);
        deliver_ok(work_a, good_response(names[i], IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u));
        look(work_a, names[i], IDEMIP_DNS_TYPE_A);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    }
}

// An answer that left the cache before its lookup is no answer. The question gives its slot back, and the caller asks
// again.
void test_a_late_lookup_of_an_old_answer_asks_again(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 1u, g_ans4, 4u));
    g_now_ms += 1000u;
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
}

static embed_u32 until(embed_u32 now_ms)
{
    IDEMIP_DNS_IO(work_a)->now_ms = now_ms;
    Dns.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    return IDEMIP_DNS_IO(work_a)->until_ms;
}

// The wait is the time to the next question that build or tick moves.
void test_the_wait_ends_when_a_question_moves(void)
{
    bind_ok(work_a, &g_cfg);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until(0u));
    IDEMIP_DNS_IO(work_a)->query_args =
        (DnsQueryArgs){.name = NAME, .type = IDEMIP_DNS_TYPE_A, .xid = (embed_u16)XID, .src_port = (embed_u16)SPORT};
    Dns.query(work_a);
    const embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_TIMEOUT_FOREVER, until(0u), "the question has no server");
    server_at(work_a, 0u, g_v4);
    TEST_ASSERT_EQUAL_UINT32(0u, until(0u));
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DNS_RETRY_MS, until(0u));
    TEST_ASSERT_EQUAL_UINT32(1u, until(IDEMIP_DNS_RETRY_MS - 1u));
    TEST_ASSERT_EQUAL_UINT32(0u, until(IDEMIP_DNS_RETRY_MS));
}

// A caller has one connection, and it can have no room now. A question over UDP goes out, and one over TCP waits with
// no change.
void test_a_question_over_tcp_waits_for_room(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    DnsIo *const io = IDEMIP_DNS_IO(work_a);
    io->tcp_busy = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT32(0u, until(0u));
    put_on_the_wire(work_a, slot);
    truncate_it(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until(0u));
    io->build_args = (DnsBuildArgs){.out = g_out, .cap = EMBED_SIZEOF(g_out), .query = slot};
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    io->tcp_busy = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT32(0u, until(0u));
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_TRUE(io->tcp);
}

// A try that had no use moves the question at once.
void test_a_try_that_fails_goes_to_the_next_server(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    server_at(work_a, 1u, g_v4_other);
    IDEMIP_DNS_IO(work_a)->cancel_args.query = slot;
    Dns.fail(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "the question is not out");
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);
    Dns.fail(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4_other, IDEMIP_DNS_IO(work_a)->dst, 4);
    IDEMIP_DNS_IO(work_a)->cancel_args.query = (embed_u8)IDEMIP_DNS_QUERIES;
    Dns.fail(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 8106 sec 5.3.1: "the DNS information from DHCP takes precedence over that from RAs for DNS queries." So the first
// server of the table has each question, until another one is the one that answers.
void test_the_first_server_has_each_question(void)
{
    static const char *const names[] = {"a.example", "b.example", "c.example"};
    (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    server_at(work_a, 1u, g_v4_other);
    for (embed_word i = 0u; i < 2u; i++)
    {
        const embed_u8 slot = ask(work_a, names[i], IDEMIP_DNS_TYPE_A);
        put_on_the_wire(work_a, slot);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);
    }
}

// A question that is out when its server goes has no answer from there, and it goes to a server that comes.
void test_a_table_with_no_server_keeps_the_questions(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    Dns.forget_servers(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    const embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "the server is not one of this host");
    g_now_ms += IDEMIP_DNS_RETRY_MS;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.tick(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until(g_now_ms));
    server_at(work_a, 0u, g_v4_other);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4_other, IDEMIP_DNS_IO(work_a)->dst, 4);
}

// --- RFC 6891, EDNS(0) -------------------------------------------------------

// RFC 1035 sec 4.2.1: "Messages carried by UDP are restricted to 512 bytes". A question without an
// OPT record, with IDEMIP_ENABLE_DNS_EDNS off or after a FORMERR, counts no additional record and takes
// a UDP response of no more than that.
void test_a_question_without_an_opt_record_takes_512_octets_at_most(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    drop_opt(work_a, slot);
    TEST_ASSERT_EQUAL_UINT(OFF_QTYPE + IDEMIP_DNS_QFIXED_LEN, IDEMIP_DNS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT16(
        0u, (embed_u16)((g_out[IDEMIP_DNS_HDR_OFF_ARCOUNT] << 8) | g_out[IDEMIP_DNS_HDR_OFF_ARCOUNT + 1u]));

    const embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, IDEMIP_DNS_MSG_MAX + 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a plain question took 513 octets");
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_DNS_IO(work_a)->edns);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
}

#if IDEMIP_ENABLE_DNS_EDNS

// The question about NAME with an OPT record, on the wire to g_v4 and g_v4_other.
static embed_u8 ask_edns(embed_u8 *w)
{
    bind_ok(w, &g_cfg);
    server_at(w, 0u, g_v4);
    server_at(w, 1u, g_v4_other);
    IDEMIP_DNS_IO(w)->query_args.name = NAME;
    IDEMIP_DNS_IO(w)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(w)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(w)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(w)->status);
    const embed_u8 slot = IDEMIP_DNS_IO(w)->query;
    put_on_the_wire(w, slot);
    return slot;
}

// RFC 6891 sec 6.1.2: an OPT record, NAME "MUST be 0 (root domain)", CLASS the payload size, TTL the
// extended RCODE and flags, and no options.
static embed_word wopt(embed_u8 *p, embed_word at, embed_u16 size, embed_u32 ttl)
{
    p[at] = 0u;
    return wrr(p, at + 1u, IDEMIP_DNS_TYPE_OPT, size, ttl, EMBED_NULL, 0u);
}

static void counts(embed_u16 ns, embed_u16 ar)
{
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_NSCOUNT, ns);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ARCOUNT, ar);
}

// RFC 6891 sec 6.1.1: "An OPT pseudo-RR (sometimes called a meta-RR) MAY be added to the additional
// data section of a request." sec 6.1.3: version '0', and a request has no RCODE to extend, so the TTL
// is zero. CLASS is IDEMIP_DNS_EDNS_UDP_SIZE.
//
// RFC 8504 sec 7: "All nodes SHOULD implement stub-resolver [RFC1034] functionality, as in Section 5.3.1 of [RFC1034],
// with support for:"
// RFC 6891 sec 6.1.2: "MUST be 0 (root domain)"
// RFC 6891 sec 6.2.3: "The requestor SHOULD place a value in this field that it can actually receive."
// RFC 6891 sec 6.2.3: "a requestor SHOULD NOT choose a value that will cause fragmentation."
// RFC 6891 sec 6.2.3: "Implementations SHOULD use their largest configured or implemented values as a starting point in
// an EDNS transaction in the absence of previous knowledge about the destination server."
// RFC 6891 sec 6.1.2: "The fixed part of an OPT RR is structured as follows:"
void test_a_question_carries_an_opt_record(void)
{
    (void)ask_edns(work_a);
    const embed_word q = IDEMIP_DNS_HDR_LEN + 13u + IDEMIP_DNS_QFIXED_LEN;
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->edns);
    TEST_ASSERT_EQUAL_UINT(q + IDEMIP_DNS_OPT_LEN, IDEMIP_DNS_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT16(
        1u, (embed_u16)((g_out[IDEMIP_DNS_HDR_OFF_ARCOUNT] << 8) | g_out[IDEMIP_DNS_HDR_OFF_ARCOUNT + 1u]));
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, g_out[q], "the OPT owner is not the root");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_TYPE_OPT, (embed_u16)((g_out[q + 1u] << 8) | g_out[q + 2u]));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_EDNS_UDP_SIZE, (embed_u16)((g_out[q + 3u] << 8) | g_out[q + 4u]));
    const embed_u8 zero[6] = {0u, 0u, 0u, 0u, 0u, 0u};
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(zero, g_out + q + 5u, 6u, "the TTL or RDLEN is not zero");

    // A server may answer without one, and the answer stands.
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_DNS_IO(work_a)->edns);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
}

// RFC 6891 sec 6.1.1: "The OPT RR MAY be placed anywhere within the additional data section." The walk steps
// over the answer and authority sections and over other additional records. sec 6.2.3 lets the
// response run to the advertised size, past the 512 octets of RFC 1035 sec 4.2.1.
//
// RFC 6891 sec 6.1.2: "Any OPTION-CODE values not understood by a responder or requestor MUST be ignored."
void test_a_response_with_an_opt_record_is_read_and_may_pass_512_octets(void)
{
    (void)ask_edns(work_a);
    embed_word at = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    const embed_u8 ns_rd[2] = {(embed_u8)(IDEMIP_DNS_LABEL_PTR | 0u), (embed_u8)OFF_COM};
    at = wptr(g_msg, at, (embed_u16)OFF_COM);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_NS, IDEMIP_DNS_CLASS_IN, 300u, ns_rd, EMBED_SIZEOF(ns_rd));
    at = wptr(g_msg, at, (embed_u16)OFF_QNAME);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_v4_other, 4u);
    (void)wopt(g_msg, at, 4096u, 0u);
    counts(1u, 2u);

    deliver_ok(work_a, EMBED_SIZEOF(g_msg));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status, "a 600-octet EDNS response was refused");
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->edns);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DNS_IO(work_a)->rcode);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);

    // One octet past the advertised size, the response is refused.
    Dns.clear(work_a);
    (void)ask_edns(work_a);
    static embed_u8 big[IDEMIP_DNS_EDNS_UDP_SIZE + 1u];
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = big, .at = g_msg, .size = EMBED_SIZEOF(g_msg));
    IDEMIP_DNS_IO(work_a)->input_args = (DnsInputArgs){
        .msg = big, .len = EMBED_SIZEOF(big), .src = g_v4, .src_port = IDEMIP_DNS_PORT, .dst_port = SPORT};
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "a response past the advertised size was taken");
}

// RFC 6891 sec 6.1.3: the EXTENDED-RCODE "Forms the upper 8 bits of extended 12-bit RCODE". BADVERS, 16, is a
// fault of the server, so RFC 1035 sec 4.2.1's "try other servers" applies. A Name Error with an OPT
// record is still final.
void test_the_extended_rcode_stands_above_the_four_header_bits(void)
{
    (void)ask_edns(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);
    embed_word at = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)wopt(g_msg, at, 4096u, 0x01000000u);
    counts(0u, 1u);
    deliver_ok(work_a, at + IDEMIP_DNS_OPT_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(16u, IDEMIP_DNS_IO(work_a)->rcode, "the EXTENDED-RCODE was not read");
    put_on_the_wire(work_a, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(g_v4_other, IDEMIP_DNS_IO(work_a)->dst, 4,
                                          "BADVERS did not move the question on");

    at = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_RCODE_NAME_ERR));
    (void)wopt(g_msg, at, 4096u, 0u);
    counts(0u, 1u);
    deliver(work_a, at + IDEMIP_DNS_OPT_LEN, g_v4_other, IDEMIP_DNS_PORT, SPORT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_RCODE_NAME_ERR, IDEMIP_DNS_IO(work_a)->rcode);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "the Name Error was not cached");
}

// sec 7: "Responders that choose not to implement the protocol extensions defined in this document
// MUST respond with a return code (RCODE) of FORMERR to messages containing an OPT record in the
// additional section and MUST NOT include an OPT record in the response." sec 6.2.2: the requestor
// "MAY issue queries without an OPT record". The question goes again, without one, to the same
// server, and then takes no more than 512 octets. A FORMERR that carries an OPT record is a format
// error within EDNS, and the question keeps its OPT record.
//
// RFC 6891 sec 7: "fall back gracefully to unextended DNS when needed."
void test_a_formerr_without_an_opt_record_sends_the_question_again_without_one(void)
{
    const embed_u8 slot = ask_edns(work_a);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_RCODE_FORMAT_ERR));
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_RCODE_FORMAT_ERR, IDEMIP_DNS_IO(work_a)->rcode);

    put_on_the_wire(work_a, slot);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_DNS_IO(work_a)->edns, "the question kept its OPT record");
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4, "the fallback went to another server");

    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, EMBED_SIZEOF(g_msg));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "a question without an OPT record took 600 octets");
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);

    Dns.clear(work_a);
    const embed_u8 again = ask_edns(work_a);
    embed_word at = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
              (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_RCODE_FORMAT_ERR));
    (void)wopt(g_msg, at, 4096u, 0u);
    counts(0u, 1u);
    deliver_ok(work_a, at + IDEMIP_DNS_OPT_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->edns);
    put_on_the_wire(work_a, again);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DNS_IO(work_a)->edns, "a FORMERR with an OPT record dropped EDNS");
}

// The response to a question with an OPT record is ERR, and changes no question, when it holds two OPT
// records (sec 6.1.1: "it MUST be the only OPT RR in that message"), an OPT record whose NAME is not
// the root (sec 6.1.2), or a record that runs past the message.
void test_a_malformed_opt_record_is_refused(void)
{
    const embed_u8 slot = ask_edns(work_a);
    embed_word base = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    embed_word at = wopt(g_msg, base, 4096u, 0u);
    at = wopt(g_msg, at, 4096u, 0u);
    counts(0u, 2u);
    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "two OPT records were taken");
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);

    base = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    at = wptr(g_msg, base, (embed_u16)OFF_QNAME);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_OPT, 4096u, 0u, EMBED_NULL, 0u);
    counts(0u, 1u);
    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "an OPT record off the root was taken");

    // The additional section counts a record the message does not hold.
    base = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    counts(0u, 1u);
    deliver_ok(work_a, base);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // The answer section counts two records and holds one.
    base = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ANCOUNT, 2u);
    deliver_ok(work_a, base);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // An OPT record whose fixed fields, or whose RDATA, run past the message.
    base = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    g_msg[base] = 0u;
    counts(0u, 1u);
    deliver_ok(work_a, base + 5u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    at = wopt(g_msg, base, 4096u, 0u);
    (void)w16(g_msg, (embed_word)(at - 2u), 4u);
    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    // With a word of 16 bits, the end of this RDATA is not a number of the word.
    (void)w16(g_msg, (embed_word)(at - 2u), 0xFFFFu);
    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    // The question waits on, and a well-formed response answers it.
    base = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    at = wopt(g_msg, base, 4096u, 0u);
    counts(0u, 1u);
    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);
}
#endif

// --- the retry sweep ---------------------------------------------------------

// The clock a deadline is stamped from is the caller's, handed to the entry that does the stamping.
// It used to be whatever the last tick had left in the context, and before the first tick that is
// zero - so a resolver that resolves at startup, which is when a resolver is most needed, stamped
// RFC 1035 sec 4.2.1's two-second retry interval at absolute millisecond 2000 and every RFC 1035
// sec 4.1.3 TTL as if the host had booted at that instant. The first tick at any real uptime then
// found both already past: the question was retried before a reply could have crossed the link, and
// the answer was thrown away before it was a second old.
//
// An hour of uptime and no tick yet, which is exactly the caller who drives Dns.tick from a timer
// that has not fired.
#define DNS_TEST_BOOT_MS 3600000u

void test_a_question_sent_before_the_first_tick_is_not_already_overdue(void)
{
    g_now_ms = DNS_TEST_BOOT_MS;
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    // A hundred milliseconds later, well inside the retry interval. Nothing is due.
    run_tick(work_a, DNS_TEST_BOOT_MS + 100u);

    // build is ERR unless the slot is IDEMIP_DNS_QUERY_NEW, so a question still on the wire refuses
    // it and one the sweep retried takes it.
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.src = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "the first tick retried a question sent 100 ms earlier: the retry "
                                  "deadline was stamped against a clock at zero");
}

void test_an_answer_cached_before_the_first_tick_keeps_its_ttl(void)
{
    const embed_u8 a[4] = {203u, 0u, 113u, 7u};

    g_now_ms = DNS_TEST_BOOT_MS;
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    // An hour to live, which is one second longer than the host has been up.
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 3600u, a, EMBED_SIZEOF(a));
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    run_tick(work_a, DNS_TEST_BOOT_MS + 100u);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status,
                                  "an answer with an hour to live was swept 100 ms after it arrived: "
                                  "the TTL was stamped against a clock at zero");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(a, IDEMIP_DNS_IO(work_a)->addr, EMBED_SIZEOF(a));
}

// RFC 1035 sec 4.2.1: "The client should try other servers and server addresses before repeating a
// query to a specific address of a server."
void test_a_timed_out_question_goes_to_the_other_server_first(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    server_at(work_a, 1u, g_v4_other);
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;

    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);

    // A sweep before the deadline changes nothing, so the question is still on the wire.
    run_tick(work_a, IDEMIP_DNS_RETRY_MS - 1u);
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    run_tick(work_a, IDEMIP_DNS_RETRY_MS);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(g_v4_other, IDEMIP_DNS_IO(work_a)->dst, 4,
                                          "the same server was asked again before the other one");

    run_tick(work_a, 2u * IDEMIP_DNS_RETRY_MS);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_v4, IDEMIP_DNS_IO(work_a)->dst, 4);
}

// The tries the configuration allows are counted, and the question is retired once they are spent
// rather than asked forever.
//
// RFC 1123 sec 6.1.3.3: "and MUST impose finite bounds on the resources consumed to respond to a single request."
// RFC 1035 sec 7.1: "The amount of work which a resolver will do in response to a client request must be limited"
void test_the_retries_run_out(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    embed_u32 now = 0;
    // RFC 1123 sec 6.1.3.3 (5) backs the interval off per try, so the clock follows the deadline the
    // send stamped rather than a flat step.
    embed_u32 wait = (embed_u32)IDEMIP_DNS_RETRY_MS;
    for (unsigned k = 0; k < g_cfg.retries; k++)
    {
        put_on_the_wire(work_a, slot);
        now += wait;
        run_tick(work_a, now);
        if (wait < (embed_u32)IDEMIP_DNS_RETRY_MAX_MS)
        {
            wait <<= 1;
        }
    }
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.src = EMBED_NULL;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a question outlived its retries");

    // The slot is still the one holding that name, so a fresh ask reuses it.
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = 0x5555u;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = 0xC002u;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_UINT16(0x5555u, IDEMIP_DNS_IO(work_a)->xid);
    put_on_the_wire(work_a, slot);
}

// RFC 1123 sec 6.1.3.3 (5): "When a DNS server or resolver retries a UDP query, the retry interval
// SHOULD be constrained by an exponential backoff algorithm, and SHOULD also have upper and lower
// bounds." The interval doubles per try rather than staying at one constant.
//
// RFC 1123 sec 6.1.3.3: "The resolver MUST implement retransmission controls to insure that it does not waste
// communication bandwidth,"
void test_the_retry_interval_backs_off(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);

    // The first send is armed at the lower bound.
    put_on_the_wire(work_a, slot);
    run_tick(work_a, (embed_u32)IDEMIP_DNS_RETRY_MS - 1u);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.src = EMBED_NULL;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a re-send went out early");
    run_tick(work_a, (embed_u32)IDEMIP_DNS_RETRY_MS);

    // The second is armed at twice it, so a tick one interval on does not release a third.
    const embed_u32 sent = (embed_u32)IDEMIP_DNS_RETRY_MS;
    put_on_the_wire(work_a, slot);
    run_tick(work_a, sent + (embed_u32)IDEMIP_DNS_RETRY_MS);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.src = EMBED_NULL;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "the second interval did not double");

    // At twice the interval it is due.
    run_tick(work_a, sent + (2u * (embed_u32)IDEMIP_DNS_RETRY_MS));
    put_on_the_wire(work_a, slot);
}

// RFC 1035 sec 2.3.4: "names 255 octets or less" is the bound on the wire form, and sec 3.1 counts
// the root's zero octet in it. A name that fits is written; one octet more of it and there is no
// message to build, because the question would not be a legal one.
void test_a_question_name_at_the_wire_bound_is_built_and_one_past_it_is_not(void)
{
    // Four labels of 63 and a fifth of one: 4*(1+63) + (1+1) + 1 root = 259 over the bound, so the
    // fifth label is what the two cases differ in. The longest legal is 253 text octets.
    static char fits[IDEMIP_DNS_NAME_TEXT_MAX + 8];
    static char over[IDEMIP_DNS_NAME_TEXT_MAX + 8];
    embed_word at = 0u;
    for (int lab = 0; lab < 3; lab++)
    {
        for (int i = 0; i < 63; i++)
        {
            fits[at++] = (char)('a' + (i % 26));
        }
        fits[at++] = '.';
    }
    for (int i = 0; i < 61; i++) // 3*64 + 1 + 61 + 1 root = 255
    {
        fits[at++] = (char)('a' + (i % 26));
    }
    fits[at] = '\0';
    EMBED_CALL(proxim.read, ProximusCfg, .dst = over, .at = fits, .size = at + 1u);
    over[at] = 'a'; // one octet more, and the wire form is 256
    over[at + 1u] = '\0';

    embed_u8 slot = ask(work_a, fits, IDEMIP_DNS_TYPE_A);
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.src = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status, "a name at the bound was refused");
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_HDR_LEN + (embed_word)IDEMIP_DNS_NAME_WIRE_MAX +
                               (embed_word)IDEMIP_DNS_QFIXED_LEN + OPT_TAIL,
                           IDEMIP_DNS_IO(work_a)->len);

    // One octet more and there is no question to register: the name is measured where it is taken in,
    // so nothing past the bound ever reaches a slot to be built from.
    Dns.clear(work_a);
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    IDEMIP_DNS_IO(work_a)->query_args.name = over;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a name past the bound was registered");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
}

// The caller's buffer is the caller's, and a build that will not fit in it writes nothing rather than
// writing what does fit: sec 4.1.2's QNAME and the QTYPE and QCLASS behind it are one question.
void test_a_build_with_no_room_for_the_question_writes_nothing(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    fill_bytes(g_out, 0xEE, EMBED_SIZEOF(g_out));
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = (embed_word)IDEMIP_DNS_HDR_LEN;
    IDEMIP_DNS_IO(work_a)->build_args.src = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a question was written past the cap");
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xEEu, g_out[0], "the buffer was written before the room was checked");
}

// RFC 1035 sec 3.1: "The domain name terminates with the zero length octet for the null label of the
// root." Written out, that root is the separator a fully qualified name ends in, and the octet after
// it is the terminator: a trailing dot names the same domain as the name without one, and both are
// written to the wire as the same octets.
void test_a_name_written_with_its_root_separator_builds_the_same_question(void)
{
    embed_u8 slot = ask(work_a, NAME ".", IDEMIP_DNS_TYPE_A);
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.src = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    static embed_u8 expect[64];
    const embed_word end = wname(expect, 0u, NAME);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(expect, g_out + IDEMIP_DNS_HDR_LEN, end,
                                     "the trailing separator was written as a label of its own");
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DNS_HDR_LEN + end + (embed_word)IDEMIP_DNS_QFIXED_LEN + OPT_TAIL,
                           IDEMIP_DNS_IO(work_a)->len);

    // The response's question, written without the separator, still answers it: sec 3.1's root is the
    // zero octet either way, so the two dotted forms encode the same name. The answer is cached under
    // the text the caller registered, which is where a lookup for it finds it.
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, OFF_AN + 2u + (embed_word)IDEMIP_DNS_RR_FIXED_LEN + 4u);
    look(work_a, NAME ".", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status,
                                  "the response's question did not match the name it was asked under");
    TEST_ASSERT_EQUAL_MEMORY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4u);
}

// RFC 5452 sec 9.1 lists what a response is matched on, and the source port of the datagram is one of
// them: "Source address ... Source port". A datagram from the right server address on some other port
// is not the answer to this question, whatever it says inside.
void test_a_response_from_the_right_server_on_another_port_answers_nothing(void)
{
    (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, 0u);
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    const embed_word len = OFF_AN + 2u + (embed_word)IDEMIP_DNS_RR_FIXED_LEN + 4u;

    deliver(work_a, len, g_v4, (embed_u16)(IDEMIP_DNS_PORT + 1u), SPORT);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status,
                                  "a datagram from another port was taken as the answer");

    // The same bytes from the port the question went to are.
    deliver_ok(work_a, len);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 4.1.2 has the response echo the question, and sec 4.1.4's encoding is a run of labels
// each behind its own length octet. A question whose last label runs past the message, and one
// carrying a label the name asked about does not have, are both names this question was not asked
// under - so the record behind them is not this question's answer and nothing is cached.
void test_a_question_whose_name_does_not_encode_the_name_asked_about_answers_nothing(void)
{
    static const struct
    {
        int trim;
        embed_u8 at;
        embed_u8 to;
        const char *why;
    } rows[] = {
        {1, 0u, 0u, "a question whose last label runs past the message answered it"},
        {0, OFF_QNAME, 8u, "a question with a longer first label answered it"},
        {0, OFF_COM, 4u, "a question with a longer last label answered it"},
        {0, OFF_QNAME, 6u, "a question whose first label ends inside the name's answered it"},
    };

    for (embed_word r = 0u; r < (EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0])); r++)
    {
        Dns.clear(work_a);
        (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
        put_on_the_wire(work_a, 0u);
        embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
        if (rows[r].trim != 0)
        {
            // The message ends inside the last label of the question.
            len = OFF_COM + 2u;
        }
        else
        {
            g_msg[rows[r].at] = rows[r].to;
        }
        deliver_ok(work_a, len);
        look(work_a, NAME, IDEMIP_DNS_TYPE_A);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, rows[r].why);
    }
}

// RFC 1035 sec 3.2.1 of the TTL: "the time interval (in seconds) that the resource record may be
// cached before it should be discarded", and sec 2.1 "Cached data is eventually discarded by a
// timeout mechanism." A cache with every slot holding an answer still inside its own interval has to
// give one up early for a name it has no slot for, and the one it gives up is the one closest to the
// discard the TTL already promises.
//
// RFC 9520 sec 3.2: "resolvers SHOULD implement measures to mitigate resource exhaustion attacks on the failed
// resolution cache."
// RFC 9520 sec 5: "Resolvers SHOULD implement measures to protect themselves and bound the amount of memory devoted to
// caching resolution failures."
void test_a_full_cache_gives_up_the_answer_closest_to_expiry(void)
{
    static char names[IDEMIP_DNS_ENTRIES + 1u][16];
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);

    // One answer per slot, each with less time left than the one before it, so the entry closest to
    // expiry is the last one written rather than the first.
    for (unsigned int i = 0u; i <= (unsigned int)IDEMIP_DNS_ENTRIES; i++)
    {
        names[i][0] = (char)('a' + (int)i);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = names[i] + 1, .at = ".test", .size = 6);

        IDEMIP_DNS_IO(work_a)->query_args.name = names[i];
        IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
        IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
        IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
        Dns.query(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
        const embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;
        put_on_the_wire(work_a, slot);

        const embed_word len = good_response(names[i], IDEMIP_DNS_TYPE_A, 900u - (embed_u32)(i * 60u), g_ans4, 4u);
        deliver_ok(work_a, len);
        look(work_a, names[i], IDEMIP_DNS_TYPE_A);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status, "the answer was not cached");
    }

    // The eighth name's answer had the least time left, so it is the one the ninth took the slot of;
    // the first, with the most, is still there.
    look(work_a, names[IDEMIP_DNS_ENTRIES - 1u], IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status,
                                  "the answer closest to expiry was kept over one with longer to live");
    look(work_a, names[0], IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status,
                                  "an answer with longer to live was given up instead");
}

// RFC 1035 sec 4.1.2 puts a QTYPE and a QCLASS behind the QNAME, so a datagram that ends with the
// name is not carrying a question at all. RFC 5452 sec 9.1 matches a response on "Question section"
// as a whole, and there is no section here to match.
void test_a_response_ending_before_its_qtype_answers_nothing(void)
{
    (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, 0u);
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    // The QNAME ends at OFF_QTYPE; two octets past it is short of the four sec 4.1.2 needs.
    deliver_ok(work_a, (embed_word)OFF_QTYPE + 2u);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status,
                                  "a datagram with no room for a QTYPE was taken as the answer");
}

// RFC 1035 sec 4.1.3's RDLENGTH "specifies the length in octets of the RDATA field", and a length
// naming more octets than the datagram carries names data that is not there. The walk stops at that
// record and does not read past the message. Such a message changes no question.
void test_a_record_whose_rdlength_runs_past_the_message_ends_the_walk(void)
{
    (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, 0u);
    embed_word len = 0u;
#if IDEMIP_ENABLE_DNS_EDNS
    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, (embed_word)(len - 4u - 2u), 200u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
#endif

    drop_opt(work_a, 0u);
    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    (void)w16(g_msg, (embed_word)(len - 4u - 2u), 200u); // the RDLENGTH ahead of the four octets of RDATA
    deliver_ok(work_a, len);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status,
                                  "a record naming more octets than arrived was read");
}

// RFC 5452 sec 4.2: "Incoming responses should be verified to have a question section that is
// equivalent to that of the outgoing query", and a record is an answer only if its owner is that
// question's name. The owner written out in full rather than as a sec 4.1.4 pointer is compared label
// by label against it, and one character of one label is enough to make it another name.
void test_a_record_whose_owner_differs_in_one_character_is_not_an_answer(void)
{
    static const char spell[2] = {'f', 'e'};
    for (int k = 0; k < 2; k++)
    {
        Dns.clear(work_a);
        (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
        put_on_the_wire(work_a, 0u);

        mhdr(XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_FLAG_RA), 1u, 1u);
        embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
        at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
        at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);
        // The owner in full rather than as a pointer, with the same two labels at the same two
        // lengths, and one character of the first either the question's or not.
        const embed_word owner = at;
        at = wname(g_msg, at, NAME);
        g_msg[owner + 7u] = (embed_u8)spell[k];
        const embed_word len = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_ans4, 4u);

        deliver_ok(work_a, len);
        look(work_a, NAME, IDEMIP_DNS_TYPE_A);
        TEST_ASSERT_EQUAL_INT_MESSAGE((k == 0) ? IDEMIP_ERR : IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status,
                                      "the owner written out in full decided the wrong way");
    }
}

// RFC 5452 sec 5: an attacker gains if it can force "multiple equivalent (identical QNAME, QTYPE, and
// QCLASS) outstanding queries at any one time to the same authoritative server", so a second ask for
// a question already on the wire is handed the slot that question occupies, with the ID and port that
// went out on it - not a second question and not a second ID.
void test_a_second_ask_for_a_question_already_on_the_wire_is_the_same_question(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = 0x4242u;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = 0xC123u;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)XID, IDEMIP_DNS_IO(work_a)->xid,
                                     "a second ask drew a second ID for a question already outstanding");
    TEST_ASSERT_EQUAL_UINT16((embed_u16)SPORT, IDEMIP_DNS_IO(work_a)->src_port);
}

// RFC 5452 sec 9.1 lists what a response is matched on. A datagram carrying no message at all is
// none of it, one that arrived over the other address family did not come from the server the
// question went to, and a datagram with no destination address named leaves sec 9.1's "Destination
// address against query source address" with nothing to compare - which is not a mismatch.
void test_a_response_is_matched_on_the_family_it_arrived_by(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire_from(work_a, slot, g_local_a);
    const embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    IDEMIP_DNS_IO(work_a)->input_args.msg = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->input_args.len = len;
    IDEMIP_DNS_IO(work_a)->input_args.src = g_v4;
    IDEMIP_DNS_IO(work_a)->input_args.dst = g_local_a;
    IDEMIP_DNS_IO(work_a)->input_args.src_port = IDEMIP_DNS_PORT;
    IDEMIP_DNS_IO(work_a)->input_args.dst_port = (embed_u16)SPORT;
    IDEMIP_DNS_IO(work_a)->input_args.ipv6 = EMBED_FALSE;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a call with no message was taken");

    // The server was set over IPv4, so a datagram announced as IPv6 is from somewhere else.
    IDEMIP_DNS_IO(work_a)->input_args.msg = g_msg;
    IDEMIP_DNS_IO(work_a)->input_args.ipv6 = EMBED_TRUE;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "a datagram of the other address family was matched to the question");

    // The same datagram over IPv4 with no destination named is taken: the question recorded the
    // address it went out from, and this caller did not say what the datagram arrived on.
    deliver(work_a, len, g_v4, IDEMIP_DNS_PORT, (embed_u16)SPORT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4u);
}

// RFC 1035 sec 3.3.1's CNAME RDATA is "A <domain-name>", so a record carrying none names nothing and
// the name of interest does not move. Once the address the restarted query of RFC 1034 sec 4.3.2 was
// looking for has been read, a further alias has nothing left to redirect: the answer is the one
// already found.
void test_an_alias_with_no_name_and_an_alias_behind_the_address_move_nothing(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    embed_u8 alias[32];
    const embed_word alias_len = wname(alias, 0, "canonical.example.com");
    mhdr((embed_u16)XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_FLAG_RA), 1u, 3u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_CNAME, IDEMIP_DNS_CLASS_IN, 600u, alias, 0u);
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_ans4, 4u);
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_CNAME, IDEMIP_DNS_CLASS_IN, 600u, alias, alias_len);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4u,
                                     "the address standing between the two aliases was not the answer");
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 4.1.4 allows a name to end in "a pointer to a prior occurance of the same name", so a
// pointer that does not point backwards is not a name. A CNAME whose RDATA is one leaves the name of
// interest unreadable, and RFC 5452 sec 6's "only accept data if it is part of the domain for which
// the query was intended" then holds every record behind it out: the exchange ends with no address.
void test_a_record_behind_an_alias_that_names_nothing_readable_is_refused(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    mhdr((embed_u16)XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_FLAG_RA), 1u, 2u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);

    // The alias RDATA is a pointer at the far end of the message, which is not a prior occurrence of
    // anything and is where the walk over it stops.
    embed_u8 forward[2];
    forward[0] = (embed_u8)(IDEMIP_DNS_LABEL_PTR | 0x00u);
    forward[1] = 0xFFu;
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_CNAME, IDEMIP_DNS_CLASS_IN, 600u, forward, EMBED_SIZEOF(forward));
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_ans4, 4u);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "an address behind an unreadable alias was cached");
}

// A reply that is cut at each octet of the name in its question answers nothing, and the question goes on.
void test_a_reply_that_is_cut_in_its_question_matches_nothing(void)
{
    const embed_u8 slot = ask(work_a, "example.com", IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    const embed_word whole = good_response("example.com", IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    for (embed_word len = IDEMIP_DNS_HDR_LEN; len <= IDEMIP_DNS_HDR_LEN + 13u; len++)
    {
        deliver_ok(work_a, len);
        TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    }
    deliver_ok(work_a, whole);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status, "the positive control");
}

// RFC 1035 sec 4.1.2's echoed QNAME is matched against the name the question was asked about, and the
// two run out together or they do not match at all. sec 3.1's "domain name terminates with the zero
// length octet for the null label of the root" is the wire's end; in the dotted form that is the
// terminator, or the separator standing for the root where a caller wrote one.
void test_an_echoed_name_that_stops_short_of_the_question_matches_nothing(void)
{
    // Two questions at once, so one short echo is held against both endings: a name whose next octet
    // is a label character, and a name whose next octet is the separator with more behind it.
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    for (unsigned k = 0; k < 2u; k++)
    {
        IDEMIP_DNS_IO(work_a)->query_args.name = (k == 0u) ? "examples.com" : "example.com";
        IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
        IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
        IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
        Dns.query(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
        put_on_the_wire(work_a, IDEMIP_DNS_IO(work_a)->query);
    }

    const embed_word len = good_response("example", IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "an echo of a shorter name answered the question");

    // A question written with the root separator is the same question: the echo without it matches.
    bind_ok(work_b, &g_cfg_b);
    server_at(work_b, 0u, g_v4);
    IDEMIP_DNS_IO(work_b)->query_args.name = "example.com.";
    IDEMIP_DNS_IO(work_b)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_b)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_b)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_b)->status);
    put_on_the_wire(work_b, IDEMIP_DNS_IO(work_b)->query);

    deliver_ok(work_b, good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_b)->status,
                                  "the root separator made the question a different one");
}

// RFC 1035 sec 4.1.3: the TTL is "the time interval that the resource record may be cached before the
// source of the information should again be consulted". A lookup past that interval is not answered
// from the entry, and the slot the spent entry holds is the one the next answer takes: sec 4.3.4's
// cache "should be discarded" once the interval is over, and nothing else is turned out for it.
void test_a_spent_entry_answers_nothing_and_is_the_slot_the_next_answer_takes(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 1u, g_ans4, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    // One second on, the interval is over. The clock is moved without a sweep, so the entry is still
    // in its slot and it is the lookup that refuses it.
    g_now_ms += 1000u;
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "an answer past its TTL was handed back");

    // A second name, answered now. It takes the spent slot rather than one holding a live answer.
    IDEMIP_DNS_IO(work_a)->query_args.name = "other.example.com";
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    put_on_the_wire(work_a, IDEMIP_DNS_IO(work_a)->query);
    deliver_ok(work_a, good_response("other.example.com", IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, "other.example.com", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4u);
}

// RFC 5452 sec 5 keeps one question on the wire at a time so an attacker cannot force "multiple
// equivalent (identical QNAME, QTYPE, and QCLASS) outstanding queries", but a question whose exchange
// is over is not outstanding: sec 9.2's unpredictable ID and port are the ones the new ask names.
void test_a_question_asked_again_after_its_answer_came_back_is_a_new_question(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = 0x7A7Au;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = 0xD00Du;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(slot, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0x7A7Au, IDEMIP_DNS_IO(work_a)->xid,
                                     "the finished slot was handed back with the ID of the exchange that ended");
    TEST_ASSERT_EQUAL_UINT16(0xD00Du, IDEMIP_DNS_IO(work_a)->src_port);
}

// RFC 5452 sec 9.1 matches a response on "Source address" together with the port it came from, so a
// datagram from the right server on a port the question was not sent to answers nothing. A question
// built with no source address of this host's recorded has nothing to hold sec 9.1's "Destination
// address against query source address" against, and is matched on the other tests alone.
void test_the_source_port_is_matched_and_a_query_with_no_local_address_takes_any_destination(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    const embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    deliver(work_a, len, g_v4, 5555u, (embed_u16)SPORT);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "a datagram from a port the server was not asked on was taken");

    // The same datagram from the port the question went to, addressed to an address the question
    // never recorded, is taken: the send above named no source.
    deliver_to(work_a, len, g_v4, IDEMIP_DNS_PORT, (embed_u16)SPORT, g_local_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1035 sec 4.1.2 puts QTYPE and QCLASS behind the QNAME, and sec 4.1.3 puts a record's fixed
// fields behind its NAME. A message that ends before either of them is not the question it echoes
// and not the record it claims. The first is RFC 5452 sec 9.1's "A mismatch and the response MUST be
// considered invalid", which leaves the question outstanding. The second has
// a record that no reader gets to the end of, and it changes no question either.
void test_a_message_ending_inside_its_own_fixed_fields_answers_nothing(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
#if IDEMIP_ENABLE_DNS_EDNS
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, (embed_word)OFF_AN + 2u + (embed_word)IDEMIP_DNS_RR_FIXED_LEN - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
#endif

    drop_opt(work_a, slot);
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    // One octet short of the echoed question's QTYPE and QCLASS.
    deliver_ok(work_a, (embed_word)OFF_AN - 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "a message ending inside the echoed question was matched to it");

    // The answer's owner is a two-octet pointer, and the ten fixed octets behind it do not fit.
    deliver_ok(work_a, (embed_word)OFF_AN + 2u + (embed_word)IDEMIP_DNS_RR_FIXED_LEN - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_DNS_IO(work_a)->ttl_s,
                                     "a record whose fixed fields ran off the end was read");
    // Nothing was cached from it, and the question waits for its answer.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status, "a truncated record was cached");
}

// RFC 1035 sec 3.3.1 makes a CNAME's RDATA "A <domain-name> which specifies the canonical or primary
// name for the owner", and RFC 1034 sec 4.3.2 has the server that meets one include "the CNAME
// record in the response" and restart "the query at the domain name specified in the data field of
// the CNAME record". The address is read from the record the alias names, and RFC 5452 sec 6's
// "only accept data if it is part of the domain for which the query was intended" still holds: the
// second record is taken because its owner is the name the first one gave.
void test_an_alias_moves_the_name_the_address_is_read_from(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    mhdr((embed_u16)XID, (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_FLAG_RA), 1u, 2u);
    embed_word at = wname(g_msg, IDEMIP_DNS_HDR_LEN, NAME);
    at = w16(g_msg, at, IDEMIP_DNS_TYPE_A);
    at = w16(g_msg, at, IDEMIP_DNS_CLASS_IN);

    embed_u8 alias[32];
    const embed_word alias_len = wname(alias, 0, "canonical.example.com");
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    const embed_word alias_at = at + (embed_word)IDEMIP_DNS_RR_FIXED_LEN;
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_CNAME, IDEMIP_DNS_CLASS_IN, 600u, alias, alias_len);
    at = wptr(g_msg, at, (embed_u16)alias_at);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_ans4, 4u);

    deliver_ok(work_a, at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4u,
                                     "the address behind the alias was not read");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(300u, IDEMIP_DNS_IO(work_a)->ttl_s,
                                     "the TTL came from the alias rather than from the address record");

    // It is cached under the name that was asked about, which is the name a later lookup has.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4u);
}

// RFC 1035 sec 4.2.1 puts a query on "port 53 (decimal)" by default, and a resolver may be pointed at
// a server listening elsewhere. RFC 3596 sec 1 adds that a resolver reaches a server over IPv6 as
// readily as over IPv4, and RFC 5452 sec 9.1 matches a response on the address family it arrived by
// as well as on the address itself.
void test_a_query_reaches_an_ipv6_server_on_the_port_it_was_given(void)
{
    bind_ok(work_a, &g_cfg);
    IDEMIP_DNS_IO(work_a)->server_args.index = 0u;
    IDEMIP_DNS_IO(work_a)->server_args.addr = g_v6;
    IDEMIP_DNS_IO(work_a)->server_args.ipv6 = EMBED_TRUE;
    IDEMIP_DNS_IO(work_a)->server_args.port = 5353u;
    IDEMIP_DNS_IO(work_a)->server_args.zone = 0u;
    Dns.set_server(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_AAAA;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    const embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;

    // The datagram goes out over IPv6, to the port the caller named, from an address of this host's.
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.src = g_ans6;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DNS_IO(work_a)->ipv6, "the query did not go out over IPv6");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(5353u, IDEMIP_DNS_IO(work_a)->dst_port, "the port the caller named was not used");
    TEST_ASSERT_EQUAL_MEMORY(g_v6, IDEMIP_DNS_IO(work_a)->dst, IDEMIP_DNS_ADDR_LEN);

    // The answer comes back the same way, and sec 9.1 matches it on all of that.
    (void)good_response(NAME, IDEMIP_DNS_TYPE_AAAA, 300u, g_ans6, 16u);
    IDEMIP_DNS_IO(work_a)->input_args.msg = g_msg;
    IDEMIP_DNS_IO(work_a)->input_args.len = OFF_AN + 2u + (embed_word)IDEMIP_DNS_RR_FIXED_LEN + 16u;
    IDEMIP_DNS_IO(work_a)->input_args.src = g_v6;
    IDEMIP_DNS_IO(work_a)->input_args.dst = g_ans6;
    IDEMIP_DNS_IO(work_a)->input_args.src_port = 5353u;
    IDEMIP_DNS_IO(work_a)->input_args.dst_port = (embed_u16)SPORT;
    IDEMIP_DNS_IO(work_a)->input_args.ipv6 = EMBED_TRUE;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status, "the answer over IPv6 was not cached");
    TEST_ASSERT_EQUAL_MEMORY(g_ans6, IDEMIP_DNS_IO(work_a)->addr, 16u);
}

// A call with nothing to work on has nothing to work on later either, so it is ERR: a lookup for the
// empty name, a query for it, and an input with no source address to match a response against - which
// RFC 5452 sec 9.1 makes one of the things a response is checked on.
void test_the_entries_refuse_what_no_later_call_supplies(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);

    look(work_a, "", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a lookup for the empty name was made");

    IDEMIP_DNS_IO(work_a)->query_args.name = "";
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status, "a question about nothing was registered");

    (void)ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, 0u);
    (void)good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    IDEMIP_DNS_IO(work_a)->input_args.msg = g_msg;
    IDEMIP_DNS_IO(work_a)->input_args.len = OFF_AN + 2u + (embed_word)IDEMIP_DNS_RR_FIXED_LEN + 4u;
    IDEMIP_DNS_IO(work_a)->input_args.src = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->input_args.dst = EMBED_NULL;
    IDEMIP_DNS_IO(work_a)->input_args.src_port = IDEMIP_DNS_PORT;
    IDEMIP_DNS_IO(work_a)->input_args.dst_port = (embed_u16)SPORT;
    IDEMIP_DNS_IO(work_a)->input_args.ipv6 = EMBED_FALSE;
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    Dns.input(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "a datagram with no source was matched against a question");
}

// Ask at @p now_ms, and let each try run out. The result is the time of the failure.
static embed_u32 fails_from(embed_u32 now_ms)
{
    g_now_ms = now_ms;
    IDEMIP_DNS_IO(work_a)->query_args.name = NAME;
    IDEMIP_DNS_IO(work_a)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_a)->query_args.xid = (embed_u16)XID;
    IDEMIP_DNS_IO(work_a)->query_args.src_port = (embed_u16)SPORT;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    const embed_u8 slot = IDEMIP_DNS_IO(work_a)->query;
    for (unsigned k = 0u; k < g_cfg.retries; k++)
    {
        put_on_the_wire(work_a, slot);
        run_tick(work_a, g_now_ms + ((embed_u32)IDEMIP_DNS_RETRY_MS << k));
    }
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->failed);
    return g_now_ms;
}

// The state of a lookup at @p now_ms.
static IdemIpStatus looks_at(embed_u32 now_ms)
{
    g_now_ms = now_ms;
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT((IDEMIP_DNS_IO(work_a)->status == IDEMIP_ERR), IDEMIP_DNS_IO(work_a)->failed);
    return IDEMIP_DNS_IO(work_a)->status;
}

// RFC 9520 sec 3.2: "When an incoming query matches a cached resolution failure, the resolver MUST NOT send any
// corresponding outgoing queries until after the cache entries expire." Each failure after it has twice the time, and
// "resolution failures MUST NOT be cached for longer than 5 minutes."
//
// RFC 9520 sec 3.2: "Resolvers MUST implement a cache for resolution failures."
// RFC 9520 sec 3.2: "Resolvers MUST cache resolution failures for at least 1 second."
// RFC 9520 sec 3.2: "The minimum cache duration SHOULD be configurable by the operator."
// RFC 9520 sec 3.2: "Resolvers SHOULD employ an exponential or linear backoff algorithm to increase the cache duration
// for persistent resolution failures."
// RFC 1123 sec 6.1.3.3: "All DNS name servers and resolvers SHOULD cache temporary failures, with a timeout period of
// the order of minutes."
void test_a_failure_is_in_the_cache_for_a_longer_time_each_time(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    embed_u32 hold = 5000u;
    embed_u32 at = 0u;
    for (unsigned k = 0u; k < 8u; k++)
    {
        at = fails_from(at);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_at(at + hold - 1u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, looks_at(at + hold));
        at += hold;
        hold = (hold < 150000u) ? (hold << 1) : 300000u;
    }
    TEST_ASSERT_EQUAL_UINT32(300000u, hold);

    // An answer ends the row of failures.
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 10u, g_ans4, 4u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, looks_at(at));
    at = fails_from(at + 10000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_at(at + 4999u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, looks_at(at + 5000u));
}

// A failure says something of the servers that this unit had, so a new table of servers starts with none.
void test_a_change_of_the_servers_ends_each_failure(void)
{
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    embed_u32 at = fails_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_at(at));
    server_at(work_a, 1u, g_v4_other);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, looks_at(at));
    Dns.forget_servers(work_a);
    server_at(work_a, 0u, g_v4);
    at = fails_from(at);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_at(at));
    Dns.forget_servers(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, looks_at(at));
}

// A caller can ask again while the answer is in the cache. A failure of that question takes no answer away.
void test_a_failure_leaves_an_answer_in_the_cache(void)
{
    const embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u));
    const embed_u32 at = fails_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, looks_at(at));
}

// The time of the answer ends before the last try does, so the failure is what the cache has then. The other type of
// the name has its own place.
void test_a_failure_takes_the_place_of_an_old_answer(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_A, 10u, g_ans4, 4u));
    slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    put_on_the_wire(work_a, slot);
    deliver_ok(work_a, good_response(NAME, IDEMIP_DNS_TYPE_AAAA, 300u, g_ans6, 16u));
    const embed_u32 at = fails_from(0u);
    TEST_ASSERT_TRUE(at > 10000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, looks_at(at));
    look(work_a, NAME, IDEMIP_DNS_TYPE_AAAA);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}

// RFC 1123 sec 6.1.3.3 (2): "After a query has been retransmitted several times without a response,
// an implementation MUST give up and return a soft error to the application." A question that gave
// up is not the same result as one still in flight, and its slot goes back.
void test_a_question_that_gave_up_returns_a_soft_error(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);

    // While the question is outstanding the lookup is BUSY.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_DNS_IO(work_a)->failed);

    embed_u32 now = 0;
    embed_u32 wait = (embed_u32)IDEMIP_DNS_RETRY_MS;
    for (unsigned k = 0; k < g_cfg.retries; k++)
    {
        put_on_the_wire(work_a, slot);
        now += wait;
        run_tick(work_a, now);
        if (wait < (embed_u32)IDEMIP_DNS_RETRY_MAX_MS)
        {
            wait <<= 1;
        }
    }

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status,
                                  "a question that gave up read as one still in flight");
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->failed);

    // The slot went back, so no question that has no answer holds the table.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_DNS_IO(work_a)->failed);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
}

// RFC 1035 sec 4.2.1 asks for a "minimum retransmission interval" of "2-5 seconds", so the deadline a
// build arms is inside that window.
//
// RFC 1035 sec 7.2: "in this case an expected round trip time of 5-10 seconds should be the worst case"
void test_the_retransmission_interval_is_inside_the_rfc_window(void)
{
    TEST_ASSERT_TRUE(IDEMIP_DNS_RETRY_MS >= 2000u);
    TEST_ASSERT_TRUE(IDEMIP_DNS_RETRY_MS <= 5000u);

    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    run_tick(work_a, 1000u);
    put_on_the_wire(work_a, slot);

    run_tick(work_a, 1000u + IDEMIP_DNS_RETRY_MS - 1u);
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    run_tick(work_a, 1000u + IDEMIP_DNS_RETRY_MS);
    put_on_the_wire(work_a, slot);
}

// The deadlines are millisecond counts that wrap, so a sweep across the wrap has to fire the deadline
// it passed and not the one still ahead of it.
void test_a_deadline_holds_across_the_millisecond_wrap(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    run_tick(work_a, 0xFFFFFFFFu - 100u);
    put_on_the_wire(work_a, slot);

    run_tick(work_a, 0xFFFFFFFFu - 50u); // still short of the deadline, past the wrap
    IDEMIP_DNS_IO(work_a)->build_args.out = g_out;
    IDEMIP_DNS_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    IDEMIP_DNS_IO(work_a)->build_args.query = slot;
    Dns.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    run_tick(work_a, IDEMIP_DNS_RETRY_MS - 100u); // the wrapped deadline itself
    put_on_the_wire(work_a, slot);
}

// --- the whole exchange ------------------------------------------------------

// query, build, input, lookup, on two borrows at once, since the borrow is the resolver.
void test_the_exchange_runs_end_to_end_on_two_borrows_at_once(void)
{
    static const embed_u8 b_answer[4] = {203u, 0u, 113u, 7u};

    embed_u8 sa = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    bind_ok(work_b, &g_cfg_b);
    server_at(work_b, 0u, g_v4_other);
    IDEMIP_DNS_IO(work_b)->query_args.name = "other.example.net";
    IDEMIP_DNS_IO(work_b)->query_args.type = IDEMIP_DNS_TYPE_A;
    IDEMIP_DNS_IO(work_b)->query_args.xid = 0xBEEFu;
    IDEMIP_DNS_IO(work_b)->query_args.src_port = 0xD100u;
    Dns.query(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_b)->status);
    embed_u8 sb = IDEMIP_DNS_IO(work_b)->query;

    put_on_the_wire(work_a, sa);
    put_on_the_wire(work_b, sb);

    // b's answer first, then a's: neither call may disturb the other borrow.
    embed_word len = good_response("other.example.net", IDEMIP_DNS_TYPE_A, 60u, b_answer, 4u);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ID, 0xBEEFu);
    deliver(work_b, len, g_v4_other, IDEMIP_DNS_PORT, 0xD100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_b)->status);

    len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ans4, IDEMIP_DNS_IO(work_a)->addr, 4);

    look(work_b, "other.example.net", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_b)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(b_answer, IDEMIP_DNS_IO(work_b)->addr, 4);

    // a's name is not b's, and b's is not a's.
    look(work_a, "other.example.net", IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    look(work_b, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_b)->status);
}

// An entry is a function of its borrow alone, so the same input on the same bytes reports the same
// thing however many times it is repeated.
void test_input_on_the_same_bytes_repeats(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);
    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);

    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    embed_u8 first[IDEMIP_DNS_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = first, .at = IDEMIP_DNS_IO(work_a)->addr, .size = EMBED_SIZEOF(first));
    embed_u32 first_ttl = IDEMIP_DNS_IO(work_a)->ttl_s;

    // The question is answered now, so the same bytes no longer match one that is on the wire.
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);

    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(first, IDEMIP_DNS_IO(work_a)->addr, IDEMIP_DNS_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(first_ttl, IDEMIP_DNS_IO(work_a)->ttl_s);

    // And a repeated lookup reports the same answer again.
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(first, IDEMIP_DNS_IO(work_a)->addr, IDEMIP_DNS_ADDR_LEN);
}

// cancel drops the question and its name, so the response that was on its way matches nothing.
void test_cancel_leaves_no_question_for_a_late_response(void)
{
    embed_u8 slot = ask(work_a, NAME, IDEMIP_DNS_TYPE_A);
    put_on_the_wire(work_a, slot);

    IDEMIP_DNS_IO(work_a)->cancel_args.query = slot;
    Dns.cancel(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);

    embed_word len = good_response(NAME, IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
    deliver_ok(work_a, len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, NAME, IDEMIP_DNS_TYPE_A);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
}

#if IDEMIP_ENABLE_DNS_PTR
// --- the name of an address, RFC 1035 sec 3.5 ----------------------------------

#define REVERSE "52.0.2.10.in-addr.arpa"

// The result of a PTR question whose one answer has the RDATA @p rd.
static void pointed(embed_u32 ttl, const embed_u8 *rd, embed_word rdlen)
{
    Dns.clear(work_a);
    const embed_u8 slot = ask(work_a, REVERSE, IDEMIP_DNS_TYPE_PTR);
    put_on_the_wire(work_a, slot);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_TYPE_PTR, g_out[IDEMIP_DNS_HDR_LEN + EMBED_SIZEOF(REVERSE) + 2u]);
    deliver_ok(work_a, good_response(REVERSE, IDEMIP_DNS_TYPE_PTR, ttl, rd, rdlen));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    look(work_a, REVERSE, IDEMIP_DNS_TYPE_PTR);
}

static void points_to(const char *want)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DNS_TYPE_PTR, IDEMIP_DNS_IO(work_a)->type);
    TEST_ASSERT_NOT_NULL(IDEMIP_DNS_IO(work_a)->text);
    TEST_ASSERT_EQUAL_STRING(want, IDEMIP_DNS_IO(work_a)->text);
}

// RFC 1035 sec 3.3.12: the RDATA is "A <domain-name> which points to some location in the domain name space." The
// question holds it for one lookup, and then a new question can go.
//
// RFC 8504 sec 7: "All nodes SHOULD implement stub-resolver [RFC1034] functionality, as in Section 5.3.1 of [RFC1034],
// with support for:"
void test_a_ptr_answer_gives_a_name(void)
{
    embed_u8 rd[IDEMIP_DNS_NAME_WIRE_MAX];
    const embed_word len = wname(rd, 0u, "Host-1_a.example.com");
    pointed(300u, rd, len);
    points_to("Host-1_a.example.com");
    look(work_a, REVERSE, IDEMIP_DNS_TYPE_PTR);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    TEST_ASSERT_NULL(IDEMIP_DNS_IO(work_a)->text);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNS_QUERIES, IDEMIP_DNS_IO(work_a)->query);
    pointed(0u, rd, len);
    points_to("Host-1_a.example.com");
    // RFC 1035 sec 4.1.4: "a sequence of labels ending with a pointer". This one is at arpa in the question.
    static const embed_u8 tail[] = {4u, 'h', 'o', 's', 't', 0xC0u, IDEMIP_DNS_HDR_LEN + 18u};
    pointed(300u, tail, EMBED_SIZEOF(tail));
    points_to("host.arpa");
}

// The longest name has 253 octets in its dotted form (RFC 1035 sec 2.3.4).
void test_the_longest_name_of_a_ptr_answer(void)
{
    char longest[IDEMIP_DNS_NAME_TEXT_MAX + 1u];
    embed_u8 rd[IDEMIP_DNS_NAME_WIRE_MAX];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = longest, .val = 'x', .bytes = EMBED_SIZEOF(longest) - 1u);
    longest[63] = '.';
    longest[127] = '.';
    longest[191] = '.';
    longest[EMBED_SIZEOF(longest) - 1u] = '\0';
    const embed_word len = wname(rd, 0u, longest);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(rd), len);
    pointed(300u, rd, len);
    points_to(longest);
    // A pointer makes a name longer than its own octets. The three labels have 192 of them, and the question has 22.
    // The last label of 38 octets fills the bound of 253, and one more is past it.
    for (embed_u8 last = 38u; last <= 39u; last++)
    {
        rd[192] = last;
        rd[193u + last] = 0xC0u;
        rd[194u + last] = IDEMIP_DNS_HDR_LEN;
        pointed(300u, rd, 195u + (embed_word)last);
        TEST_ASSERT_EQUAL_INT((last == 38u) ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
        rd[193u + last] = 'x';
        rd[194u + last] = 'x';
    }
}

// A record with no host name in it is no answer, and nothing of it comes to the caller.
void test_a_ptr_answer_with_no_host_name_is_none(void)
{
    static const embed_u8 wrong[] = {0u, 1u, ' ', '.', '\\', 0x7Fu, 0x80u, 0xFFu};
    embed_u8 rd[8] = {3u, 'a', 'b', 'c', 1u, 'd', 0u, 0u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(wrong); i++)
    {
        rd[2] = wrong[i];
        pointed(300u, rd, 7u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
        TEST_ASSERT_NULL(IDEMIP_DNS_IO(work_a)->text);
        TEST_ASSERT_FALSE(IDEMIP_DNS_IO(work_a)->failed);
    }
    rd[2] = 'b';
    pointed(300u, rd, 7u);
    points_to("abc.d");
    pointed(300u, rd, 8u); // the name ends before the RDATA does
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    pointed(300u, rd, 5u); // and here it does not end in it
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    pointed(300u, rd, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    static const embed_u8 root[] = {0u};
    pointed(300u, root, EMBED_SIZEOF(root));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    // The pointer goes to the first octet of the TTL. One has the form 01, which RFC 1035 sec 4.1.4 reserves. The other
    // is the length of a label that is longer than the message.
    static const embed_u8 to_ttl[] = {0xC0u, IDEMIP_DNS_HDR_LEN + EMBED_SIZEOF(REVERSE) + 1u + 4u + 2u + 4u};
    pointed(0x40000000u, to_ttl, EMBED_SIZEOF(to_ttl));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    pointed(0x3F000000u, to_ttl, EMBED_SIZEOF(to_ttl));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
    // This one goes to its own record, and a pointer goes back only.
    static const embed_u8 ahead[] = {0xC0u, 0xFFu};
    pointed(300u, ahead, EMBED_SIZEOF(ahead));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DNS_IO(work_a)->status);
}

// The first record with a host name is the answer. A record of another type, and one with no such name, are none.
void test_the_first_good_ptr_record_is_the_answer(void)
{
    static const embed_u8 bad[] = {1u, ' ', 0u};
    embed_u8 rd[2][32];
    const embed_word one = wname(rd[0], 0u, "one.example");
    const embed_word two = wname(rd[1], 0u, "two.example");
    const embed_u8 slot = ask(work_a, REVERSE, IDEMIP_DNS_TYPE_PTR);
    put_on_the_wire(work_a, slot);
    embed_word at = good_response(REVERSE, IDEMIP_DNS_TYPE_PTR, 300u, bad, EMBED_SIZEOF(bad));
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_A, IDEMIP_DNS_CLASS_IN, 300u, g_ans4, 4u);
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_PTR, IDEMIP_DNS_CLASS_IN, 300u, rd[0], one);
    at = wptr(g_msg, at, (embed_u16)IDEMIP_DNS_HDR_LEN);
    at = wrr(g_msg, at, IDEMIP_DNS_TYPE_PTR, IDEMIP_DNS_CLASS_IN, 200u, rd[1], two);
    (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ANCOUNT, 4u);
    deliver_ok(work_a, at);
    look(work_a, REVERSE, IDEMIP_DNS_TYPE_PTR);
    points_to("one.example");
}

// Each question of this type has a place for its answer, and there are IDEMIP_DNS_PTRS of them.
void test_the_ptr_questions_share_their_places(void)
{
    static const char *const names[IDEMIP_DNS_QUERIES + 1u] = {"1.in-addr.arpa", "2.in-addr.arpa", "3.in-addr.arpa",
                                                               "4.in-addr.arpa", "5.in-addr.arpa"};
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    DnsQueryArgs *const args = &IDEMIP_DNS_IO(work_a)->query_args;
    *args = (DnsQueryArgs){.type = IDEMIP_DNS_TYPE_PTR, .xid = (embed_u16)XID, .src_port = (embed_u16)SPORT};
    for (unsigned i = 0u; i <= IDEMIP_DNS_PTRS; i++)
    {
        args->name = names[i];
        Dns.query(work_a);
        TEST_ASSERT_EQUAL_INT((i < IDEMIP_DNS_PTRS) ? IDEMIP_OK : IDEMIP_BUSY, IDEMIP_DNS_IO(work_a)->status);
    }
    // A question for an address has no such place.
    args->type = IDEMIP_DNS_TYPE_A;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT((IDEMIP_DNS_PTRS < IDEMIP_DNS_QUERIES) ? IDEMIP_OK : IDEMIP_BUSY,
                          IDEMIP_DNS_IO(work_a)->status);
    // The end of a question gives its place back.
    IDEMIP_DNS_IO(work_a)->cancel_args.query = 0u;
    Dns.cancel(work_a);
    args->type = IDEMIP_DNS_TYPE_PTR;
    Dns.query(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DNS_IO(work_a)->status);
}
#endif

// --- a caller that does not come back ------------------------------------------

// A question about @p name of the type A, at the clock of the suite.
static IdemIpStatus ask_more(const char *name, embed_u16 type)
{
    IDEMIP_DNS_IO(work_a)->now_ms = g_now_ms;
    IDEMIP_DNS_IO(work_a)->query_args =
        (DnsQueryArgs){.name = name, .type = type, .xid = (embed_u16)XID, .src_port = (embed_u16)SPORT};
    Dns.query(work_a);
    return IDEMIP_DNS_IO(work_a)->status;
}

// An answer or an error that nobody reads holds its slot for IDEMIP_DNS_UNREAD_MS, and then a new question gets the
// slot. The question that is on the wire keeps its own.
void test_a_result_that_nobody_reads_gives_its_slot_back(void)
{
    static const char *const names[] = {"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"};
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    g_now_ms = 5000u;
    for (unsigned i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ask_more(names[i], IDEMIP_DNS_TYPE_A));
        put_on_the_wire(work_a, IDEMIP_DNS_IO(work_a)->query);
        const embed_word len = good_response(names[i], IDEMIP_DNS_TYPE_A, 300u, g_ans4, 4u);
        if (i == 1u)
        {
            (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_FLAGS,
                      (embed_u16)(IDEMIP_DNS_FLAG_QR | IDEMIP_DNS_FLAG_RD | IDEMIP_DNS_RCODE_NAME_ERR));
            (void)w16(g_msg, IDEMIP_DNS_HDR_OFF_ANCOUNT, 0u);
        }
        if (i != 2u)
        {
            deliver_ok(work_a, (embed_word)((i == 1u) ? len - 16u : len));
        }
    }
    g_now_ms += IDEMIP_DNS_UNREAD_MS - 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ask_more(names[4], IDEMIP_DNS_TYPE_A));
    g_now_ms += 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ask_more(names[4], IDEMIP_DNS_TYPE_A));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ask_more(names[5], IDEMIP_DNS_TYPE_A));
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_DNS_IO(work_a)->query);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ask_more(names[2], IDEMIP_DNS_TYPE_A));
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_DNS_IO(work_a)->query);
}

#if IDEMIP_ENABLE_DNS_PTR
// The same holds for the place of a name, and for a question that no server answers.
void test_a_ptr_question_that_nobody_reads_gives_its_place_back(void)
{
    static const char *const names[] = {"1.in-addr.arpa", "2.in-addr.arpa", "3.in-addr.arpa", "4.in-addr.arpa"};
    bind_ok(work_a, &g_cfg);
    server_at(work_a, 0u, g_v4);
    g_now_ms = 5000u;
    for (unsigned i = 0u; i < IDEMIP_DNS_PTRS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ask_more(names[i], IDEMIP_DNS_TYPE_PTR));
    }
    unsigned sent = 0u;
    IDEMIP_DNS_IO(work_a)->build_args = (DnsBuildArgs){.out = g_out, .cap = EMBED_SIZEOF(g_out)};
    for (unsigned i = 0u; i < 200u; i++)
    {
        for (embed_u8 slot = 0u; slot < IDEMIP_DNS_PTRS; slot++)
        {
            IDEMIP_DNS_IO(work_a)->build_args.query = slot;
            Dns.build(work_a);
            sent += (IDEMIP_DNS_IO(work_a)->status == IDEMIP_OK) ? 1u : 0u;
        }
        run_tick(work_a, g_now_ms + 1000u);
    }
    TEST_ASSERT_GREATER_THAN_UINT(IDEMIP_DNS_PTRS, sent);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ask_more("9.in-addr.arpa", IDEMIP_DNS_TYPE_PTR));
}
#endif
