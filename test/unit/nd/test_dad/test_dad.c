// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for dad, modeled on test_phy. It tests two things and nothing else:
//
//   the contract
//     1. the borrow is the caller's, so the suite declares it and passes it to every entry
//     2. every entry is called with a null borrow and must refuse
//     3. the borrow IS the interface, so two interfaces share not one byte
//     4. a canary past IDEMIP_DAD_BORROW is intact after every case
//     5. the published offset map is ordered, aligned, and does not overlap
//     6. clear zeroes the regions, and a borrow no one cleared is refused
//     7. BUSY and ERR are separated by whether retrying can ever succeed
//
//   RFC 4862 sec 5.4
//     every test the section states, each case naming the sentence it holds to.
//
// RFC 4862 prints no byte vectors: it states rules in prose, so what is asserted here is the property
// each sentence states. The one printed vector this unit touches is RFC 4291 sec 2.7.1's
// solicited-node range, FF02:0:0:0:0:1:FF00:0000 through FF02:0:0:0:0:1:FFFF:FFFF, which is asserted
// directly.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/nd/dad.h"

#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because RFC 4862 sec 5 performs autoconfiguration "on a
// per-interface basis". A canary follows each so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_DAD_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_DAD_BORROW + 16))
static embed_u8 *work_b;

#define STATE_OFF ((embed_word)IDEMIP_DAD_OFF_CTX)
#define TABLE_OFF ((embed_word)IDEMIP_DAD_OFF_ENTRIES)
#define STATE_END ((embed_word)IDEMIP_DAD_OFF_END)

#define IO(w) IDEMIP_DAD_IO(w)

// RFC 2464 sec 4 prints the interface identifier for the Ethernet address 34-56-78-9A-BC-DE as
// 36-56-78-FF-FE-9A-BC-DE, and sec 5 appends it to FE80::/64.
static const embed_u8 g_ll_hw[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0,    0,    0,    0,    0,    0,
                                                      0x36, 0x56, 0x78, 0xFF, 0xFE, 0x9A, 0xBC, 0xDE};
static const embed_u8 g_ll_other[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
// RFC 3849 reserves 2001:DB8::/32 for documentation.
static const embed_u8 g_global[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_global2[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
static const embed_u8 g_multicast[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_unspecified[IDEMIP_IP6_ADDR_LEN] = {0};

// RFC 4862 sec 5.1: DupAddrDetectTransmits, "Default: 1", and a value of zero turns the procedure off.
static const IdemIpDadCfg g_cfg_one = {1u, EMBED_FALSE};
static const IdemIpDadCfg g_cfg_three = {3u, EMBED_FALSE};
static const IdemIpDadCfg g_cfg_off = {0u, EMBED_FALSE};
static const IdemIpDadCfg g_cfg_loopback = {1u, EMBED_TRUE};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_DAD_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_DAD_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_DAD_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_DAD_BORROW");
    }
}

// The random octets each tick hands over, a new value on every tick, and the nonce of the last
// solicitation sent, which an echo sends back. A build without RFC 7527 sends no nonce, so its echo
// carries none.
static embed_u8 g_tick_nonce[IDEMIP_DAD_NONCE_LEN];
static embed_u32 g_tick_count;
static embed_u8 g_sent_nonce[IDEMIP_DAD_NONCE_LEN];
static embed_bool g_sent_has_nonce;

void setUp(void)
{
    g_sent_has_nonce = EMBED_FALSE;
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_dad);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_dad);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// Every entry, in namespace order, so a new one added to DadNs is added here too.
static void call_every_entry(embed_u8 *w)
{
    Dad.clear(w);
    Dad.bind(w);
    Dad.start(w);
    Dad.stop(w);
    Dad.find(w);
    Dad.ns_in(w);
    Dad.na_in(w);
    Dad.tick(w);
}

static void bind_cfg(embed_u8 *w, const IdemIpDadCfg *cfg)
{
    Dad.clear(w);
    IO(w)->bind_args.cfg = cfg;
    Dad.bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
}

static void start_at(embed_u8 *w, const embed_u8 *addr, embed_u32 now_ms, embed_bool delay, embed_bool hw_derived,
                     embed_u32 retrans_ms, embed_u32 rand)
{
    IO(w)->start_args.addr = addr;
    IO(w)->start_args.now_ms = now_ms;
    IO(w)->start_args.delay = delay;
    IO(w)->start_args.hw_derived = hw_derived;
    IO(w)->start_args.retrans_ms = retrans_ms;
    IO(w)->start_args.rand = rand;
    Dad.start(w);
}

static void tick_at(embed_u8 *w, embed_u32 now_ms)
{
    g_tick_count++;
    g_tick_nonce[0] = 0xA5u;
    g_tick_nonce[1] = 0x5Au;
    g_tick_nonce[2] = (embed_u8)(g_tick_count >> 24);
    g_tick_nonce[3] = (embed_u8)(g_tick_count >> 16);
    g_tick_nonce[4] = (embed_u8)(g_tick_count >> 8);
    g_tick_nonce[5] = (embed_u8)g_tick_count;
    IO(w)->tick_args.nonce = g_tick_nonce;
    IO(w)->tick_args.now_ms = now_ms;
    Dad.tick(w);
    if (IO(w)->owe.ns && IO(w)->nonce != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = g_sent_nonce, .at = IO(w)->nonce, .size = IDEMIP_DAD_NONCE_LEN);
        g_sent_has_nonce = EMBED_TRUE;
    }
}

static void ns_in_nonce(embed_u8 *w, const embed_u8 *target, embed_bool unspecified, const embed_u8 *nonce,
                        embed_u8 nonce_len)
{
    IO(w)->ns_in_args.target = target;
    IO(w)->ns_in_args.nonce = nonce;
    IO(w)->ns_in_args.nonce_len = nonce_len;
    IO(w)->ns_in_args.unspecified = unspecified;
    Dad.ns_in(w);
}

static void ns_in(embed_u8 *w, const embed_u8 *target, embed_bool unspecified)
{
    ns_in_nonce(w, target, unspecified, EMBED_NULL, 0u);
}

// The node's own last solicitation, come back to it.
static void ns_echo(embed_u8 *w, const embed_u8 *target)
{
    ns_in_nonce(w, target, EMBED_TRUE, g_sent_has_nonce ? g_sent_nonce : EMBED_NULL,
                g_sent_has_nonce ? (embed_u8)IDEMIP_DAD_NONCE_LEN : 0u);
}

static void na_in(embed_u8 *w, const embed_u8 *target)
{
    IO(w)->na_in_args.target = target;
    Dad.na_in(w);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The borrow IS the interface, and the operand block is in it, so two interfaces share no byte at
// all. This is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    bind_cfg(work_a, &g_cfg_one);
    bind_cfg(work_b, &g_cfg_three);

    start_at(work_a, g_ll_hw, 0u, EMBED_FALSE, EMBED_TRUE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    start_at(work_b, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_b)->status);

    // a's machine is still a's after b's call.
    IO(work_a)->addr_args.addr = g_ll_hw;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_b)->addr_args.addr = g_ll_hw;
    Dad.find(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_b)->status, "one borrow found the other's address");
}

// A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry
// this module has.
void test_clear_on_one_borrow_leaves_the_other_untouched(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + STATE_OFF, .val = 0xC3, .bytes = STATE_END - STATE_OFF);
    Dad.clear(work_a);
    for (embed_word i = STATE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[i], "clear on one borrow wrote into another");
    }
}

// An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change
// what this one reports. This is the determinism the design is named for.
void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    bind_cfg(work_a, &g_cfg_three);
    bind_cfg(work_b, &g_cfg_three);
    start_at(work_a, g_global, 100u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    start_at(work_b, g_global, 100u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);

    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    IdemIpMs first = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->deadline);
    tick_at(work_b, 100u);
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_UINT32(
        first, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->deadline));
}

// --- the published map -------------------------------------------------------

void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DAD_OFF_IO);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_DAD_OFF_CTX >= EMBED_SIZEOF(DadIo),
                             "the context starts inside the operand block");
    TEST_ASSERT_TRUE_MESSAGE(TABLE_OFF >= (embed_word)IDEMIP_DAD_OFF_CTX, "the table starts before the context");
    TEST_ASSERT_EQUAL_UINT(TABLE_OFF + ((embed_word)IDEMIP_IP6_ADDRESSES << IDEMIP_DAD_ENTRY_SHIFT), STATE_END);
    TEST_ASSERT_TRUE_MESSAGE(STATE_END <= (embed_word)IDEMIP_DAD_BORROW, "the map runs past IDEMIP_DAD_BORROW");
}

void test_every_published_offset_is_aligned(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DAD_OFF_CTX & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, TABLE_OFF & (IDEMIP_ALIGN - 1u));
}

void test_the_io_macro_reaches_the_operand_block(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_DAD_OFF_IO, (embed_u8 *)IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_DAD_OFF_IO, (embed_u8 *)IO(work_b));
}

// --- clear and bind ----------------------------------------------------------

void test_clear_reports_ok(void)
{
    Dad.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

void test_clear_zeroes_the_table(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_DAD_BORROW);
    Dad.clear(work_a);
    for (embed_word i = TABLE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, work_a[i], "clear left a table byte set");
    }
}

// The context comes out zeroed apart from the four octets of the mark that says these bytes were
// cleared, so no bound configuration survives into the next use of the borrow.
void test_clear_zeroes_the_context_apart_from_the_mark(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_DAD_BORROW);
    Dad.clear(work_a);
    embed_word set = 0;
    for (embed_word i = STATE_OFF; i < TABLE_OFF; i++)
    {
        if (work_a[i] != 0x00u)
        {
            set++;
        }
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(4u, set, "clear must zero the context apart from the cleared mark");
}

// The operand block is the caller's, so clear does not touch what the caller put there.
void test_clear_leaves_the_operand_block_alone(void)
{
    Dad.clear(work_a);
    IO(work_a)->start_args.addr = g_global;
    IO(work_a)->start_args.now_ms = 0x1234u;
    Dad.clear(work_a);
    TEST_ASSERT_EQUAL_PTR(g_global, IO(work_a)->start_args.addr);
    TEST_ASSERT_EQUAL_UINT32(0x1234u, IO(work_a)->start_args.now_ms);
}

// A borrow no one cleared holds no mark, so every entry but clear refuses it. Retrying cannot help,
// so it is ERR.
void test_an_uncleared_borrow_is_refused(void)
{
    IO(work_a)->bind_args.cfg = &g_cfg_one;
    Dad.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    tick_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    ns_in(work_a, g_global, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    na_in(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

void test_bind_refuses_a_null_configuration(void)
{
    Dad.clear(work_a);
    IO(work_a)->bind_args.cfg = EMBED_NULL;
    Dad.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// sec 5.1 makes the variables a per-interface setting, so nothing runs until one is bound.
void test_start_refuses_an_unbound_borrow(void)
{
    Dad.clear(work_a);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- opening a machine, sec 5.4 ----------------------------------------------

// sec 5.4: the procedure runs "on all unicast addresses prior to assigning them to an interface". A
// multicast address is not one being assigned, so no retry can make it one.
void test_start_refuses_a_multicast_address(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_multicast, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// sec 5.4: "Duplicate Address Detection MUST NOT be performed on anycast addresses (note that anycast
// addresses cannot syntactically be distinguished from unicast addresses)." The octets cannot say
// which it is, so the caller does, and the same address is taken as a unicast one.
void test_start_refuses_an_anycast_address(void)
{
    bind_cfg(work_a, &g_cfg_one);
    IO(work_a)->start_args.addr = g_global;
    IO(work_a)->start_args.retrans_ms = 0u;
    IO(work_a)->start_args.rand = 0u;
    IO(work_a)->start_args.now_ms = 0u;
    IO(work_a)->start_args.delay = EMBED_FALSE;
    IO(work_a)->start_args.hw_derived = EMBED_FALSE;
    IO(work_a)->start_args.anycast = EMBED_TRUE;
    Dad.start(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "DAD was started on an anycast address");
    // No slot was taken, so the same address opens as a unicast one.
    IO(work_a)->start_args.anycast = EMBED_FALSE;
    Dad.start(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// RFC 4861 sec 6.3.4: "The RetransTimer variable SHOULD be copied from the Retrans Timer field, if
// the received value is non-zero." A router may put any 32-bit millisecond value there, and the wait
// sec 5.4 measures with it is that value, not a bound.
void test_a_retrans_timer_past_a_32_bit_deadline_is_served_whole(void)
{
    const embed_u32 retrans = 0xFFFFFFFFu; // 49.7 days, past what a 32-bit deadline could arm

    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, retrans, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // The first tick sends the solicitation and arms the wait at the advertised RetransTimer.
    tick_at(work_a, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(
        (IdemIpMs)retrans,
        EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->deadline),
        "the advertised Retrans Timer was held at a bound");

    // Half way through it the address is still tentative, where a clamped deadline would have passed.
    tick_at(work_a, 0x7FFFFFFFu);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->verdict.unique, "the wait ended at half the advertised Retrans Timer");
}

void test_start_refuses_the_unspecified_address(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_unspecified, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

void test_start_refuses_a_null_address(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, EMBED_NULL, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// One address is in the machine once. A second open on it is the wrong state, and a retry stays
// wrong, so it is ERR.
void test_start_refuses_an_address_already_in_the_table(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// A table with no free slot is BUSY, because a stop frees one and the same call then succeeds.
void test_a_full_table_is_busy_and_a_stop_frees_a_slot(void)
{
    bind_cfg(work_a, &g_cfg_one);
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = addr, .at = g_global, .size = EMBED_SIZEOF(addr));
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP6_ADDRESSES; i++)
    {
        addr[15] = (embed_u8)(0x10u + i);
        start_at(work_a, addr, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    addr[15] = 0xEE;
    start_at(work_a, addr, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);

    embed_u8 freed[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = freed, .at = g_global, .size = EMBED_SIZEOF(freed));
    freed[15] = 0x10u;
    IO(work_a)->addr_args.addr = freed;
    Dad.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    addr[15] = 0xEE;
    start_at(work_a, addr, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

void test_stop_refuses_an_address_that_is_not_in_the_table(void)
{
    bind_cfg(work_a, &g_cfg_one);
    IO(work_a)->addr_args.addr = g_global;
    Dad.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

void test_find_refuses_an_address_that_is_not_in_the_table(void)
{
    bind_cfg(work_a, &g_cfg_one);
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// sec 5.4: "An interface whose DupAddrDetectTransmits variable is set to zero does not perform
// Duplicate Address Detection."
//
// RFC 4862 sec 5.1: "A node MUST allow the following autoconfiguration-related variable to be configured by system
// management for each multicast-capable interface"
void test_zero_transmits_skips_the_procedure(void)
{
    bind_cfg(work_a, &g_cfg_off);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.unique,
                             "a zero DupAddrDetectTransmits leaves the address unique at once");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_UNIQUE, IO(work_a)->state);
    TEST_ASSERT_FALSE(IO(work_a)->owe.ns);

    // RFC 9131 sec 6.1.2: the address is preferred on this call, so the first advertisement comes
    // with it and the rest follow RetransTimer apart. Then no tick has anything to fire for it.
    TEST_ASSERT_EQUAL(IDEMIP_ENABLE_ND6_GRATUITOUS_NA, IO(work_a)->owe.na);
    unsigned advertised = IO(work_a)->owe.na ? 1u : 0u;
    for (embed_u32 now = 100000u; now < 200000u; now += 100000u / 8u)
    {
        tick_at(work_a, now);
        if (IO(work_a)->status == IDEMIP_BUSY)
        {
            break;
        }
        TEST_ASSERT_TRUE(IO(work_a)->owe.na);
        TEST_ASSERT_FALSE(IO(work_a)->owe.ns);
        advertised++;
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ENABLE_ND6_GRATUITOUS_NA ? IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT : 0u, advertised);
}

// --- soliciting, sec 5.4.2 ---------------------------------------------------

// sec 5.4.2: "Before sending a Neighbor Solicitation, an interface MUST join the all-nodes multicast
// address and the solicited-node multicast address of the tentative address."
void test_the_first_tick_joins_and_solicits(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_ll_hw, 0u, EMBED_FALSE, EMBED_TRUE, 1000u, 0u);
    tick_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.join, "sec 5.4.2 joins before the first solicitation");
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->sent);
}

// sec 5.4.2: "the solicitation's Target Address is set to the address being checked".
void test_the_solicitation_target_is_the_address_being_checked(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_ll_hw, 0u, EMBED_FALSE, EMBED_TRUE, 1000u, 0u);
    tick_at(work_a, 0u);
    TEST_ASSERT_NOT_NULL(IO(work_a)->target);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_ll_hw, IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4291 sec 2.7.1: a solicited-node address "is formed by taking the low-order 24 bits of an
// address (unicast or anycast) and appending those bits to the prefix FF02:0:0:0:0:1:FF00::/104".
// RFC 4862 sec 5.4.2 sets the solicitation's "IP destination ... to the solicited-node multicast address of
// the target address".
void test_the_solicited_node_address_is_the_prefix_and_the_low_24_bits(void)
{
    static const embed_u8 expected[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0,    0,    0,    0,
                                                           0,    0,    0, 1, 0xFF, 0x9A, 0xBC, 0xDE};
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_ll_hw, 0u, EMBED_FALSE, EMBED_TRUE, 1000u, 0u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, IO(work_a)->solicited, IDEMIP_IP6_ADDR_LEN);
}

// The same section prints the range the result must lie in: FF02:0:0:0:0:1:FF00:0000 through
// FF02:0:0:0:0:1:FFFF:FFFF.
void test_the_solicited_node_address_lies_in_the_printed_range(void)
{
    static const embed_u8 low[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0, 0, 0};
    static const embed_u8 high[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0,    0,    0,    0,
                                                       0,    0,    0, 1, 0xFF, 0xFF, 0xFF, 0xFF};
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = IO(work_a)->solicited, .other = low,
                                .bytes = IDEMIP_IP6_ADDR_LEN) >= 0);
    TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = IO(work_a)->solicited, .other = high,
                                .bytes = IDEMIP_IP6_ADDR_LEN) <= 0);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(low, IO(work_a)->solicited, 13);
}

// RFC 4862 sec 5.4.2: the node "SHOULD delay joining the solicited-node multicast address by a random delay
// between 0 and MAX_RTR_SOLICITATION_DELAY", which RFC 4861 sec 10 puts at 1 second.
void test_the_delay_is_drawn_between_zero_and_max_rtr_solicitation_delay(void)
{
    bind_cfg(work_a, &g_cfg_one);
    for (embed_u32 r = 0; r < 0x10000u; r += 0x0400u)
    {
        Dad.clear(work_a);
        IO(work_a)->bind_args.cfg = &g_cfg_one;
        Dad.bind(work_a);
        start_at(work_a, g_global, 1000u, EMBED_TRUE, EMBED_FALSE, 1000u, r);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_TRUE_MESSAGE(
            EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->deadline) >= 1000u,
            "the delay ran backwards");
        TEST_ASSERT_TRUE_MESSAGE(
            EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->deadline) <=
                1000u + IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS,
            "the delay ran past MAX_RTR_SOLICITATION_DELAY");
    }
}

// The delay holds the join and the solicitation back until it is due, and nothing else is due
// meanwhile, which is BUSY and not a fault.
void test_the_delay_holds_the_first_solicitation_back(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_TRUE, EMBED_FALSE, 1000u, 0xFFFFu);
    // The deadline is a 64-bit stamp; tick takes the 32-bit clock the API is stated in, and this
    // one was computed from a 32-bit now_ms, so the narrowing is exact and is spelled out.
    IdemIpMs due = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->deadline);
    TEST_ASSERT_TRUE(due > 0u);
    tick_at(work_a, (embed_u32)(due - 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->owe.ns);
    tick_at(work_a, (embed_u32)due);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
}

// Without the sec 5.4.2 delay the first solicitation is due on the next tick.
void test_no_delay_solicits_on_the_next_tick(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 500u, EMBED_FALSE, EMBED_FALSE, 1000u, 0xFFFFu);
    TEST_ASSERT_EQUAL_UINT32(
        500u, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->deadline));
    tick_at(work_a, 500u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
}

// sec 5.4.2: "a node sends DupAddrDetectTransmits Neighbor Solicitations, each separated by
// RetransTimer milliseconds".
void test_solicitations_are_spaced_by_retrans_timer(void)
{
    bind_cfg(work_a, &g_cfg_three);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 700u, 0u);
    for (embed_u8 i = 1; i <= 3u; i++)
    {
        // A millisecond before the deadline nothing is due, so the spacing is a floor and not just
        // the value the deadline was armed with.
        if (i > 1u)
        {
            tick_at(work_a, (embed_u32)(i - 1u) * 700u - 1u);
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status,
                                          "a solicitation went out before RetransTimer had passed");
            TEST_ASSERT_FALSE(IO(work_a)->owe.ns);
        }
        tick_at(work_a, (embed_u32)(i - 1u) * 700u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.ns, "a solicitation was not due when RetransTimer had passed");
        TEST_ASSERT_EQUAL_UINT8(i, IO(work_a)->sent);
        TEST_ASSERT_EQUAL_UINT32((embed_u32)i * 700u, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg,
                                                                 .stored = &IO(work_a)->deadline));

        // sec 5.4.2: "Before sending a Neighbor Solicitation, an interface MUST join the all-nodes
        // multicast address and the solicited-node multicast address of the tentative address." The
        // join is the first solicitation's, the delay above having held it back, and a later one
        // joins nothing it is not already in.
        if (i == 1u)
        {
            TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.join, "the first solicitation did not join the groups");
        }
        else
        {
            TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->owe.join, "a group was joined again mid-procedure");
        }

        // The state each solicitation leaves. Without this the suite cannot tell PROBING from WAIT,
        // and a procedure that ended one RetransTimer early would read the same.
        if (i < 3u)
        {
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_PROBING, IO(work_a)->state,
                                          "solicitations remain, so the procedure is still probing");
        }
        else
        {
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_WAIT, IO(work_a)->state,
                                          "the last solicitation begins sec 5.1's wait, not another probe");
        }
        TEST_ASSERT_FALSE(IO(work_a)->verdict.unique);

        // sec 5.4: the address stays tentative for the whole procedure, which is what makes
        // sec 5.4.3's "MUST NOT respond to a Neighbor Solicitation for a tentative address" hold
        // through every one of the three. tick does not report it, find does.
        IO(work_a)->addr_args.addr = g_global;
        Dad.find(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->tentative, "the address is tentative until the procedure ends");
    }

    // sec 5.4: unique when nothing fires "within RetransTimer milliseconds after having sent
    // DupAddrDetectTransmits Neighbor Solicitations". Three were sent, so that is one RetransTimer
    // past the third and no sooner, and no fourth solicitation goes out.
    tick_at(work_a, 2100u - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.unique);

    tick_at(work_a, 2100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.unique,
                             "the procedure did not end one RetransTimer after the last NS");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_UNIQUE, IO(work_a)->state);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->owe.ns, "a fourth solicitation went out past DupAddrDetectTransmits");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(3u, IO(work_a)->sent, "the count must stop at DupAddrDetectTransmits");

    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->tentative, "an address the procedure passed is no longer tentative");
}

// RFC 4862 sec 5.4: the address is unique when no test fires "within RetransTimer milliseconds after having
// sent DupAddrDetectTransmits Neighbor Solicitations", which sec 5.1 states as "the time a node waits
// after sending the last Neighbor Solicitation before ending the Duplicate Address Detection
// process".
//
// RFC 9131 sec 5: "DAD MUST be performed on all unicast addresses prior to assigning them to an interface."
void test_the_procedure_ends_one_retrans_timer_after_the_last_solicitation(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 700u, 0u);
    tick_at(work_a, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_WAIT, IO(work_a)->state);

    tick_at(work_a, 699u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.unique);

    tick_at(work_a, 700u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.unique, "the address was not declared unique after RetransTimer");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_UNIQUE, IO(work_a)->state);
}

// The same wait, with a RetransTimer no deadline can hold. RFC 4861 sec 6.3.4 lets a Router
// Advertisement set that timer, so the value reaching start is a remote party's. A deadline is an
// absolute stamp read as a span below half the clock's range, so a value past that bound arms one
// already due and RFC 4862 sec 5.4's "within RetransTimer milliseconds after having sent
// DupAddrDetectTransmits Neighbor Solicitations" collapses to the next tick - the address is
// declared unique a millisecond after the single solicitation, before any defence could arrive.
void test_a_retrans_timer_past_the_deadline_span_still_waits(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 0xFFFFFFFFu, 0u);
    tick_at(work_a, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_WAIT, IO(work_a)->state);

    tick_at(work_a, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "the wait ended on the tick after the NS");
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->verdict.unique,
                              "a RetransTimer past the deadline span ended the wait on the next tick");
}

// RFC 4861 sec 6.3.4: an unspecified field "should be ignored and the host should continue using
// whatever value it is already using", so a zero RetransTimer takes RFC 4861 sec 10's 1,000 ms.
void test_a_zero_retrans_timer_takes_the_rfc_4861_default(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 0u, 0u);
    tick_at(work_a, 0u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ND6_RETRANS_TIMER_MS, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg,
                                                                     .stored = &IO(work_a)->deadline));
}

// A tick with no deadline reached is BUSY: nothing is wrong, and a later tick makes progress.
void test_a_tick_with_nothing_due_is_busy(void)
{
    bind_cfg(work_a, &g_cfg_one);
    tick_at(work_a, 5000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
}

// One event per call, so two machines due at once take two ticks and neither is lost.
void test_a_tick_reports_one_event_per_call(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    start_at(work_a, g_global2, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);

    tick_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_global, IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
    tick_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_global2, IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
    tick_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
}

// --- receiving a solicitation, sec 5.4.3 -------------------------------------

// sec 5.4.3: "If a Neighbor Solicitation for a tentative address is received before one is sent, the
// tentative address is a duplicate."
void test_a_solicitation_received_before_one_is_sent_is_a_duplicate(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    ns_in(work_a, g_global, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.duplicate, "a solicitation before one was sent is a duplicate");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state);
}

// sec 5.4.3: "If the actual number of Neighbor Solicitations received exceeds the number expected
// based on the loopback semantics (e.g., the interface does not loop back the packet, yet one or more
// solicitations was received), the tentative address is a duplicate."
void test_a_solicitation_beyond_the_loopback_expectation_is_a_duplicate(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);

    // This interface does not loop back, so one received solicitation is one too many. RFC 7527 sec 4.2
    // reaches the same answer: it carries no nonce this node sent.
    ns_in(work_a, g_global, EMBED_TRUE);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ENABLE_ND6_ENHANCED_DAD ? 0u : 1u, IO(work_a)->received);
}

// The same rule the other way: an interface that loops its own multicast back expects the ones it
// sent, so the first one is not a duplicate. Without RFC 7527 the one past it is. With it, the nonce
// says the copy is this node's own, and sec 4.2 drops it.
void test_a_looped_back_solicitation_is_not_a_duplicate(void)
{
    bind_cfg(work_a, &g_cfg_loopback);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);

    ns_echo(work_a, g_global);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->verdict.duplicate,
                              "the node's own looped-back solicitation is not a duplicate");
    TEST_ASSERT_TRUE(IO(work_a)->tentative);

    ns_echo(work_a, g_global);
    TEST_ASSERT_EQUAL_INT_MESSAGE(!IDEMIP_ENABLE_ND6_ENHANCED_DAD, IO(work_a)->verdict.duplicate,
                                  "a second copy of the node's own solicitation read wrong");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_ND6_ENHANCED_DAD, IO(work_a)->verdict.looped);
}

// sec 5.4.3: "If the target address is tentative, and the source address is a unicast address, the
// solicitation's sender is performing address resolution on the target; the solicitation should be
// silently ignored." RFC 4862 sec 5.4.3: "In all cases, a node MUST NOT respond to a Neighbor Solicitation for a
// tentative address", and tentative reports that.
// RFC 9131 sec 8.5: "the host SHOULD silently ignore the received Neighbor Solicitation from the router"
void test_a_solicitation_from_a_unicast_source_is_ignored(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    ns_in(work_a, g_global, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->verdict.duplicate, "a unicast-sourced solicitation is not a duplicate test");
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->received);
    TEST_ASSERT_TRUE(IO(work_a)->tentative);
}

// RFC 4862 sec 5.4.3: "If the target address is not tentative (i.e., it is assigned to the receiving
// interface), the solicitation is processed as described in [RFC4861]", which is what a false
// tentative reports.
void test_a_solicitation_for_an_unknown_target_is_not_tentative(void)
{
    bind_cfg(work_a, &g_cfg_one);
    ns_in(work_a, g_global, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->tentative);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.duplicate);
}

// An address the procedure already declared unique is assigned, so a solicitation for it is
// RFC 4861's to process and not a sec 5.4.3 test.
void test_a_solicitation_for_a_unique_address_is_not_tentative(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 700u, 0u);
    tick_at(work_a, 0u);
    tick_at(work_a, 700u);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.unique);
    ns_in(work_a, g_global, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->tentative);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.duplicate);
}

// --- receiving an advertisement, sec 5.4.4 -----------------------------------

// sec 5.4.4 (1): "If the target address is tentative, the tentative address is not unique."
void test_an_advertisement_for_a_tentative_address_is_a_duplicate(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    na_in(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state);
}

// RFC 4862 sec 5.4.4 (3): "Otherwise, the advertisement is processed as described in [RFC4861]."
void test_an_advertisement_for_an_unknown_target_is_not_tentative(void)
{
    bind_cfg(work_a, &g_cfg_one);
    na_in(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->tentative);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.duplicate);
}

// --- when detection fails, sec 5.4.5 -----------------------------------------

// sec 5.4.5: "If the address is a link-local address formed from an interface identifier based on the
// hardware address, which is supposed to be uniquely assigned (e.g., EUI-64 for an Ethernet
// interface), IP operation on the interface SHOULD be disabled."
void test_a_duplicate_hardware_derived_link_local_disables_ip(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_ll_hw, 0u, EMBED_FALSE, EMBED_TRUE, 1000u, 0u);
    na_in(work_a, g_ll_hw);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.disable_ip, "sec 5.4.5 disables IP operation on this one");
}

// sec 5.4.5: "if the duplicate link-local address is not formed from an interface identifier based on
// the hardware address, which is supposed to be uniquely assigned, IP operation on the interface MAY
// be continued."
void test_a_duplicate_link_local_that_is_not_hardware_derived_leaves_ip_up(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_ll_other, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    na_in(work_a, g_ll_other);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->verdict.disable_ip,
                              "only a hardware-derived link-local disables IP operation");
}

// The rule is about a link-local address, so a duplicate global address formed from the same
// hardware identifier does not disable IP operation.
void test_a_duplicate_global_address_does_not_disable_ip(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_TRUE, 1000u, 0u);
    na_in(work_a, g_global);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.disable_ip);
}

// sec 5.4.5: a duplicate "MUST NOT be assigned to an interface", so no later tick ever declares it
// unique.
void test_a_duplicate_never_becomes_unique(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 700u, 0u);
    tick_at(work_a, 0u);
    na_in(work_a, g_global);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    for (embed_u32 t = 700u; t <= 7000u; t += 700u)
    {
        tick_at(work_a, t);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "a duplicate still had a deadline to fire");
        TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->verdict.unique, "a duplicate address was declared unique");
    }
}

// A duplicate holds its slot until the caller stops it, so find keeps reporting the same answer.
void test_a_duplicate_holds_its_answer_until_it_is_stopped(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 700u, 0u);
    na_in(work_a, g_global);
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state);
    TEST_ASSERT_FALSE(IO(work_a)->tentative);

    IO(work_a)->addr_args.addr = g_global;
    Dad.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// Two interfaces run their own machines: a duplicate on one says nothing about the other.
void test_two_borrows_run_independent_machines(void)
{
    bind_cfg(work_a, &g_cfg_one);
    bind_cfg(work_b, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 700u, 0u);
    start_at(work_b, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 700u, 0u);

    na_in(work_a, g_global);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);

    IO(work_b)->addr_args.addr = g_global;
    Dad.find(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_b)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_DELAY, IO(work_b)->state,
                                  "a duplicate on one interface moved the other's machine");

    tick_at(work_b, 0u);
    tick_at(work_b, 700u);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_b)->verdict.unique, "the second interface's address was held back by the first's");
}

// --- RFC 9131 sec 6.1.2, the advertisements of a new global address ------------

// One solicitation at 0, then the RetransTimer of 1000 that ends the procedure.
static void pass_at_1000(embed_u8 *w, const embed_u8 *addr)
{
    bind_cfg(w, &g_cfg_one);
    start_at(w, addr, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(w, 0u);
    TEST_ASSERT_TRUE(IO(w)->owe.ns);
    TEST_ASSERT_FALSE(IO(w)->owe.na);
    tick_at(w, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    TEST_ASSERT_TRUE(IO(w)->verdict.unique);
}

#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
// RFC 9131 sec 6.1.2: "a node SHOULD send up to MAX_NEIGHBOR_ADVERTISEMENT Neighbor Advertisement messages", "These
// advertisements MUST be separated by at least RetransTimer seconds", and without Optimistic DAD the
// first "SHOULD be sent as soon as" "An address changes the state from tentative to preferred".
//
// RFC 4861 sec 7.2.6: "These advertisements MUST be separated by at least RetransTimer seconds."
void test_a_global_address_that_passes_announces_itself_retrans_timer_apart(void)
{
    pass_at_1000(work_a, g_global);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.na, "the first advertisement did not come with the pass");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_global, IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);

    for (embed_u8 n = 1u; n < (embed_u8)IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT; n++)
    {
        const embed_u32 due = 1000u + (1000u * n);
        tick_at(work_a, due - 1u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "an advertisement came inside RetransTimer");
        tick_at(work_a, due);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_TRUE(IO(work_a)->owe.na);
        TEST_ASSERT_FALSE(IO(work_a)->verdict.unique);
        TEST_ASSERT_FALSE(IO(work_a)->owe.ns);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_UNIQUE, IO(work_a)->state);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_global, IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
    }

    tick_at(work_a, 1000000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "an advertisement past MAX_NEIGHBOR_ADVERTISEMENT");
}

// The interval is the RetransTimer the machine was opened with, which RFC 4861 sec 6.3.4 lets a Router
// Advertisement set.
void test_the_advertisements_take_the_machine_s_retrans_timer(void)
{
    bind_cfg(work_a, &g_cfg_off);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 2500u, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.na);
    tick_at(work_a, 2499u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    tick_at(work_a, 2500u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.na);
}
#endif

// "notify its first-hop routers when it configures a new global IPv6 address": a link-local address
// sends none. With IDEMIP_ENABLE_ND6_GRATUITOUS_NA off, a global one sends none either.
void test_only_a_global_address_announces_itself(void)
{
    pass_at_1000(work_a, g_ll_hw);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->owe.na, "a link-local address announced itself");
    tick_at(work_a, 1000000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);

    pass_at_1000(work_b, g_global);
    TEST_ASSERT_EQUAL(IDEMIP_ENABLE_ND6_GRATUITOUS_NA, IO(work_b)->owe.na);
}

// --- the operands an entry cannot work from -------------------------------------

// Every entry works over an address the caller holds, and one naming none has nothing to look up. A
// borrow clear has not run on is not a table either, and neither is one nobody bound a configuration
// to: RFC 4862 sec 5.4 counts the solicitations by DupAddrDetectTransmits, which the configuration
// carries.
void test_the_entries_refuse_a_call_that_names_no_address(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->addr_args.addr = EMBED_NULL;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a lookup for no address was answered");
    Dad.stop(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a stop of no address was made");

    ns_in(work_a, EMBED_NULL, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a solicitation for no target was taken");
    na_in(work_a, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "an advertisement for no target was taken");

    // Bytes clear has not run on.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b, .val = 0xFF, .bytes = IDEMIP_DAD_BORROW);
    IO(work_b)->addr_args.addr = g_global;
    Dad.find(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_b)->status, "find read an uncleared borrow");
    Dad.stop(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_b)->status, "stop read an uncleared borrow");
    ns_in(work_b, g_global, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_b)->status, "ns_in read an uncleared borrow");
    na_in(work_b, g_global);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_b)->status, "na_in read an uncleared borrow");
    tick_at(work_b, 1000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_b)->status, "tick read an uncleared borrow");

    // Cleared, and with no configuration bound to it.
    Dad.clear(work_b);
    tick_at(work_b, 1000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_b)->status, "a tick ran with no configuration bound");
}

// RFC 4291 sec 2.5.6: the link-local prefix is ten bits, so FEC0::/10 shares the first octet and is
// not link-local. RFC 4862 sec 5.4.5 stops an interface whose link-local address is a duplicate, and
// that is the address the rule reads.
void test_the_link_local_test_is_the_first_ten_bits(void)
{
    static const embed_u8 site_local[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0xC0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, site_local, 1000u, EMBED_FALSE, EMBED_TRUE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    na_in(work_a, site_local);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->verdict.disable_ip,
                              "an address sharing the link-local first octet stopped the interface");
}

// RFC 4862 sec 5.4.3: an advertisement whose Target Address is one this node holds is a duplicate
// only while that address is tentative. Once sec 5.4.4 has made it unique the advertisement says
// nothing about it - the two hosts are the same host, or the neighbour is confused - and RFC 4861
// sec 7.2.5 is where a reply to it belongs.
void test_an_advertisement_about_an_address_already_unique_is_not_a_duplicate(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    tick_at(work_a, 3000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_UNIQUE, IO(work_a)->state, "the address never became unique");

    na_in(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->tentative, "a unique address was reported as tentative");
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_UNIQUE, IO(work_a)->state,
                                  "an advertisement made a unique address a duplicate");
}

// RFC 4862 sec 5.4.3's second test is on "the actual number of Neighbor Solicitations received
// exceeds the number expected based on the loopback semantics", so an interface that loops its own
// back expects every one it sent. DupAddrDetectTransmits is one octet, so an interface can be asked
// for as many solicitations as the count of received ones can hold - and the count holds there
// rather than turning over and reading as fewer than were sent.
void test_the_count_of_looped_back_solicitations_holds_at_the_top_of_its_width(void)
{
    static const IdemIpDadCfg cfg_many = {0xFFu, EMBED_TRUE};
    bind_cfg(work_a, &cfg_many);
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // One solicitation out and the same one back, as many times as the octet holds.
    embed_u32 now = 1000u;
    for (embed_u32 k = 0; k < 0xFFu; k++)
    {
        tick_at(work_a, now);
        now += 1000u;
        ns_echo(work_a, g_global);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }

    // The count is at the top of its octet now, and the address is still waiting out the last
    // solicitation. Two more loopbacks land on a count that cannot rise, and do not read as
    // solicitations from somebody else.
    ns_echo(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    ns_echo(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // Every solicitation it saw was one of its own, so the address is still tentative and not a
    // duplicate: the count never rose above the number sent.
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state,
                                      "the count of loopbacks turned over and read as another node's");
}

// RFC 4862 sec 5.4.5: an address the detection found a duplicate for "MUST NOT be assigned to an
// interface", and the sweep that runs the detection has nothing left to do for it - the same way it
// has nothing left for one already unique. Both are passed over, and the entry behind them is not.
void test_the_sweep_passes_over_an_address_it_has_already_decided(void)
{
    bind_cfg(work_a, &g_cfg_one);

    // One address made a duplicate by an advertisement while it was tentative.
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    tick_at(work_a, 1000u);
    na_in(work_a, g_global);
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state,
                                  "the advertisement was not a duplicate");

    // A second address behind it, which the sweep does reach.
    start_at(work_a, g_global2, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    tick_at(work_a, 2000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "the sweep stopped at the address it had already decided");
    IO(work_a)->addr_args.addr = g_global2;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(1u, IO(work_a)->sent, "the second address never had its solicitation sent");
}

// RFC 4862 sec 5.4: the address is unique once no advertisement for it comes over the
// whole of the detection, which includes the interval after the last solicitation goes out. An
// advertisement arriving inside that interval is still about a tentative address.
void test_an_advertisement_inside_the_last_interval_is_still_about_a_tentative_address(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // The one solicitation this configuration asks for has gone out and the wait is running.
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_WAIT, IO(work_a)->state, "the solicitation did not start the wait");

    na_in(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->tentative, "an address inside its last interval was not tentative");
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state,
                                  "an advertisement inside the last interval did not make the address a duplicate");
}

// RFC 4862 sec 5.4 sends DupAddrDetectTransmits solicitations, and the address is tentative for all
// of them: an advertisement arriving between two of them is about a tentative address as much as one
// arriving after the last.
void test_an_advertisement_between_two_solicitations_is_about_a_tentative_address(void)
{
    bind_cfg(work_a, &g_cfg_three);
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DAD_STATE_PROBING, IO(work_a)->state,
                                  "the first of three solicitations did not leave the address probing");

    na_in(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->tentative, "an address between two solicitations was not tentative");
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state);
}

#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
// --- RFC 7527, Enhanced Duplicate Address Detection --------------------------

// RFC 7527 sec 4.1: the sender "MUST generate a random nonce associated with the interface address, MUST store
// the nonce internally, and MUST include the nonce in the Nonce option included in the NS(DAD)", and
// RFC 7527 sec 4: "each Enhanced DAD probe uses a different nonce".
//
// RFC 3971 sec 5.3.2: "The length of the random number MUST be at least 6 bytes."
void test_each_solicitation_carries_the_nonce_of_its_tick(void)
{
    bind_cfg(work_a, &g_cfg_three);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    embed_u8 first[IDEMIP_DAD_NONCE_LEN];
    for (embed_u32 k = 0u; k < 3u; k++)
    {
        tick_at(work_a, k * 1000u);
        TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
        TEST_ASSERT_NOT_NULL(IO(work_a)->nonce);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_tick_nonce, IO(work_a)->nonce, IDEMIP_DAD_NONCE_LEN);
        if (k == 0u)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = first, .at = IO(work_a)->nonce, .size = IDEMIP_DAD_NONCE_LEN);
        }
        else
        {
            TEST_ASSERT_FALSE_MESSAGE(idemip_bytes_eq(first, IO(work_a)->nonce, IDEMIP_DAD_NONCE_LEN),
                                      "two solicitations carried one nonce");
        }
    }
    IO(work_a)->addr_args.addr = g_global;
    Dad.find(work_a);
    TEST_ASSERT_NULL_MESSAGE(IO(work_a)->nonce, "a call that sends nothing reported a nonce");
}

// A solicitation needs a nonce, so a tick with no random octets is refused and sends nothing.
void test_a_tick_without_a_nonce_is_refused(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    IO(work_a)->tick_args.nonce = EMBED_NULL;
    IO(work_a)->tick_args.now_ms = 0u;
    Dad.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->owe.ns);
}

// RFC 7527 sec 4.2: "If a match is found, the node SHOULD log a system management message, SHOULD update any
// statistics counter, and MUST drop the received message." The address stays tentative.
//
// RFC 3971 sec 5.3.3: "the sender MUST store the nonce internally so that it can recognize any replies containing that
// particular nonce."
void test_a_solicitation_with_a_nonce_this_node_sent_is_its_own_come_back(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    ns_echo(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.looped);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_TRUE(IO(work_a)->tentative);
}

// sec 4.2: "If the received NS(DAD) message includes a nonce and no match is found with any stored
// nonce, the node SHOULD log a system management message for a DAD-failed state". A nonce of another
// length, or none, is not one this node sent either.
// RFC 7527 sec 4.2: "If the received NS(DAD) message includes a nonce and no match is found with any stored nonce, the
// node SHOULD log a system management message for a DAD-failed state and SHOULD update any statistics counter."
void test_a_solicitation_without_a_nonce_this_node_sent_is_a_duplicate(void)
{
    static const embed_u8 other[IDEMIP_DAD_NONCE_LEN] = {1u, 2u, 3u, 4u, 5u, 6u};
    static embed_u8 longer[IDEMIP_DAD_NONCE_LEN + 8u];
    const struct
    {
        const embed_u8 *nonce;
        embed_u8 len;
    } rows[] = {
        {other, (embed_u8)IDEMIP_DAD_NONCE_LEN},
        {longer, (embed_u8)EMBED_SIZEOF(longer)},
        {EMBED_NULL, 0u},
    };
    for (embed_word row = 0u; row < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); row++)
    {
        bind_cfg(work_a, &g_cfg_one);
        start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
        tick_at(work_a, 0u);
        if (rows[row].nonce == longer)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = longer, .at = g_sent_nonce, .size = IDEMIP_DAD_NONCE_LEN);
        }
        ns_in_nonce(work_a, g_global, EMBED_TRUE, rows[row].nonce, rows[row].len);
        TEST_ASSERT_FALSE(IO(work_a)->verdict.looped);
        TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.duplicate, "another node's solicitation did not make a duplicate");
    }
}

// sec 4.1: "If any probe is looped back within RetransTimer milliseconds after having sent
// DupAddrDetectTransmits NS(DAD) messages, the interface continues with another MAX_MULTICAST_SOLICIT
// number of NS(DAD) messages transmitted RetransTimer milliseconds apart." "If no probe is looped back
// within RetransTimer milliseconds after MAX_MULTICAST_SOLICIT NS(DAD) messages are sent, the probing
// stops."
void test_a_come_back_adds_a_round_of_max_multicast_solicit_solicitations(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    ns_echo(work_a, g_global);

    unsigned sent = 0u;
    embed_u32 now = 1000u;
    for (; now <= 1000u * (IDEMIP_ND6_MAX_MULTICAST_SOLICIT - 1u) + 1000u; now += 1000u)
    {
        tick_at(work_a, now);
        TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.ns, "the round after a come back sent no solicitation");
        TEST_ASSERT_FALSE(IO(work_a)->verdict.unique);
        sent++;
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ND6_MAX_MULTICAST_SOLICIT, sent);
    tick_at(work_a, now - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    tick_at(work_a, now);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.unique, "a round with no come back did not end the probing");
}

// An interface that loops its own multicast back returns one copy of each solicitation, which RFC
// 4862 sec 5.4.3 expects, so only a copy past those starts another round.
void test_an_interface_that_loops_back_expects_one_copy_per_solicitation(void)
{
    bind_cfg(work_a, &g_cfg_loopback);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    ns_echo(work_a, g_global);
    tick_at(work_a, 1000u);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.unique, "the interface's own copy started another round");

    bind_cfg(work_a, &g_cfg_loopback);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    ns_echo(work_a, g_global);
    ns_echo(work_a, g_global);
    tick_at(work_a, 1000u);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.ns, "a copy past the interface's own did not start another round");
    TEST_ASSERT_FALSE(IO(work_a)->verdict.unique);
}

// The entry keeps the nonces of its last IDEMIP_DAD_NONCES solicitations, so one older than those
// reads as another node's.
void test_a_nonce_older_than_the_kept_ones_is_another_node_s(void)
{
    static const IdemIpDadCfg cfg_more = {(embed_u8)(IDEMIP_DAD_NONCES + 1u), EMBED_FALSE};
    bind_cfg(work_a, &cfg_more);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    tick_at(work_a, 0u);
    embed_u8 oldest[IDEMIP_DAD_NONCE_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = oldest, .at = g_sent_nonce, .size = IDEMIP_DAD_NONCE_LEN);
    for (embed_u32 k = 1u; k <= IDEMIP_DAD_NONCES; k++)
    {
        tick_at(work_a, k * 1000u);
        TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    }
    ns_echo(work_a, g_global);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.looped, "the newest nonce was not kept");
    ns_in_nonce(work_a, g_global, EMBED_TRUE, oldest, (embed_u8)IDEMIP_DAD_NONCE_LEN);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->verdict.duplicate, "a nonce past the kept ones matched");
}

// The rounds go on while the link loops the solicitations back, so the counts of solicitations sent
// and of copies come back hold at the top of their octets.
void test_the_counts_of_a_link_that_keeps_looping_hold_at_their_ceilings(void)
{
    bind_cfg(work_a, &g_cfg_one);
    start_at(work_a, g_global, 0u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    embed_u32 now = 0u;
    for (unsigned k = 0u; k < 300u; k++)
    {
        tick_at(work_a, now);
        TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
        ns_echo(work_a, g_global);
        now += 1000u;
    }
    TEST_ASSERT_EQUAL_UINT8(0xFFu, IO(work_a)->sent);
    for (unsigned k = 0u; k < 300u; k++)
    {
        ns_echo(work_a, g_global);
        TEST_ASSERT_TRUE(IO(work_a)->verdict.looped);
        TEST_ASSERT_FALSE(IO(work_a)->verdict.duplicate);
    }
}
#endif

// --- RFC 4429, the Optimistic Address ----------------------------------------------

static void start_optimistic(embed_u8 *w, const embed_u8 *addr, const IdemIpDadCfg *cfg)
{
    bind_cfg(w, cfg);
    IO(w)->start_args.optimistic = EMBED_TRUE;
    start_at(w, addr, 0u, EMBED_TRUE, EMBED_FALSE, 1000u, 0xFFFFFFFFu);
}

// sec 3.3: "A host MAY choose to configure a new address as an Optimistic Address." A build without
// RFC 4429 holds no such address and refuses it.
void test_start_takes_an_optimistic_address_only_with_rfc_4429(void)
{
    start_optimistic(work_a, g_global, &g_cfg_one);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD ? IDEMIP_OK : IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL(IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD, IO(work_a)->optimistic);
}

#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
// sec 3.3: "The host SHOULD NOT delay before sending Neighbor Solicitation messages." The start asks
// for the longest sec 5.4.2 delay, and the first tick still joins and solicits.
// RFC 4429 sec 3.3: "The host MUST join the all-nodes multicast address and the solicited-node multicast address of the
// Tentative address."
void test_an_optimistic_address_solicits_without_the_delay(void)
{
    start_optimistic(work_a, g_global, &g_cfg_one);
    tick_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.ns, "an optimistic address waited out the sec 5.4.2 delay");
    TEST_ASSERT_TRUE(IO(work_a)->owe.join);
    TEST_ASSERT_TRUE(IO(work_a)->optimistic);
}

// sec 3.3: "The node MUST reply to a Neighbor Solicitation for an Optimistic Address from a unicast
// address, but the reply MUST have the Override flag cleared (O=0)." So the address is not tentative,
// and it is not a duplicate.
void test_a_solicitation_from_a_unicast_source_for_an_optimistic_address_is_answered(void)
{
    start_optimistic(work_a, g_global, &g_cfg_one);
    tick_at(work_a, 0u);
    ns_in(work_a, g_global, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->tentative, "an optimistic address was held as tentative");
    TEST_ASSERT_TRUE(IO(work_a)->optimistic);
    TEST_ASSERT_FALSE(IO(work_a)->verdict.duplicate);
}

// sec 3.3: "The node MUST NOT reply to a Neighbor Solicitation for an Optimistic Address from the
// unspecified address. Receipt of such an NS indicates that the address is a duplicate".
// RFC 4429 sec 3.3: "The node MUST NOT reply to a Neighbor Solicitation for an Optimistic Address from the unspecified
// address." RFC 4429 sec 3.3: "Receipt of such an NS indicates that the address is a duplicate, and it MUST be
// deconfigured".
void test_a_solicitation_from_the_unspecified_address_for_an_optimistic_address_is_a_duplicate(void)
{
    start_optimistic(work_a, g_global, &g_cfg_one);
    ns_in(work_a, g_global, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->optimistic, "the answer did not say the address was optimistic");
    TEST_ASSERT_FALSE(IO(work_a)->tentative);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DAD_STATE_DUPLICATE, IO(work_a)->state);
}

// sec 4.2: "When an NA is received from the collidee defending the address, the ON immediately stops
// using the address and deconfigures it."
void test_an_advertisement_for_an_optimistic_address_is_a_duplicate(void)
{
    start_optimistic(work_a, g_global, &g_cfg_one);
    tick_at(work_a, 0u);
    na_in(work_a, g_global);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.duplicate);
    TEST_ASSERT_TRUE(IO(work_a)->optimistic);
    TEST_ASSERT_FALSE(IO(work_a)->tentative);
}

// sec 3.3: "When DAD completes for an Optimistic Address, the address is no longer Optimistic".
void test_an_optimistic_address_stops_being_optimistic_when_the_procedure_ends(void)
{
    start_optimistic(work_a, g_ll_other, &g_cfg_one);
    IO(work_a)->addr_args.addr = g_ll_other;
    Dad.find(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->optimistic);
    TEST_ASSERT_FALSE(IO(work_a)->tentative);
    tick_at(work_a, 0u);
    tick_at(work_a, 1000u);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.unique);
    TEST_ASSERT_FALSE(IO(work_a)->optimistic);
    Dad.find(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->optimistic);
    TEST_ASSERT_FALSE(IO(work_a)->tentative);
}

#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
// RFC 9131 sec 6.1.2: the first advertisement goes when "A new Optimistic Address is assigned to the
// node interface", and the next ones RetransTimer apart, so each goes with a solicitation. The pass
// sends the ones still owed.
void test_an_optimistic_global_address_announces_itself_with_its_solicitations(void)
{
    start_optimistic(work_a, g_global, &g_cfg_one);
    tick_at(work_a, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->owe.na, "the first advertisement did not come with the assignment");
    TEST_ASSERT_TRUE(IO(work_a)->optimistic);
    tick_at(work_a, 1000u);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.unique);
    TEST_ASSERT_TRUE(IO(work_a)->owe.na);
    TEST_ASSERT_FALSE(IO(work_a)->optimistic);
    for (embed_u8 n = 2u; n < (embed_u8)IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT; n++)
    {
        tick_at(work_a, 1000u * n - 1u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
        tick_at(work_a, 1000u * n);
        TEST_ASSERT_TRUE(IO(work_a)->owe.na);
    }
    tick_at(work_a, 1000000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "an advertisement past MAX_NEIGHBOR_ADVERTISEMENT");
}

// More solicitations than MAX_NEIGHBOR_ADVERTISEMENT: the advertisements stop at that count, and the
// pass sends none.
void test_an_optimistic_address_sends_no_more_than_max_neighbor_advertisement(void)
{
    static const IdemIpDadCfg cfg_many = {(embed_u8)(IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT + 2u), EMBED_FALSE};
    start_optimistic(work_a, g_global, &cfg_many);
    embed_u8 announced = 0u;
    for (embed_u8 k = 0u; k < cfg_many.transmits; k++)
    {
        tick_at(work_a, 1000u * k);
        TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
        announced = (embed_u8)(announced + (IO(work_a)->owe.na ? 1u : 0u));
    }
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT, announced);
    tick_at(work_a, 1000u * cfg_many.transmits);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.unique);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->owe.na, "the pass sent an advertisement past the count");
    tick_at(work_a, 1000000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
}

// RFC 9131 is for "a new global IPv6 address", so an optimistic link-local address sends none.
void test_an_optimistic_link_local_address_does_not_announce_itself(void)
{
    start_optimistic(work_a, g_ll_other, &g_cfg_one);
    tick_at(work_a, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    TEST_ASSERT_FALSE(IO(work_a)->owe.na);
}
#endif
#endif

// --- the wait, and a solicitation that did not go out ------------------------

static embed_u32 wait_at(embed_u32 now_ms)
{
    IO(work_a)->tick_args.now_ms = now_ms;
    Dad.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    return IO(work_a)->until_ms;
}

// The wait ends when the tick has its next step, and an address that passed its test has none.
void test_the_wait_ends_at_the_next_step(void)
{
    bind_cfg(work_a, &g_cfg_one);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(1000u));
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(1000u));
    tick_at(work_a, 1000u);
    TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
    TEST_ASSERT_EQUAL_UINT32(1000u, wait_at(1000u));
    TEST_ASSERT_EQUAL_UINT32(1u, wait_at(1999u));
    tick_at(work_a, 1999u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "the tick had work before the wait ended");
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(2000u));
    tick_at(work_a, 2000u);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.unique);
    // RFC 9131 sec 6.1.2 can have advertisements after the test. Then the wait has no end.
    for (embed_u32 at = 2000u; at < 60000u; at += 1000u)
    {
        tick_at(work_a, at);
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(60000u));
    Dad.wait(EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = IDEMIP_DAD_BORROW);
    Dad.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, IO(work_a)->until_ms);
}

static IdemIpStatus unsent(const embed_u8 *addr)
{
    IO(work_a)->addr_args.addr = addr;
    Dad.unsent(work_a);
    return IO(work_a)->status;
}

// RFC 4862 sec 5.4: "considered unique if none of the tests indicate the presence of a duplicate address within
// RetransTimer milliseconds after having sent DupAddrDetectTransmits Neighbor Solicitations." One that did not go out
// does not count, so the same solicitation is due again and RetransTimer starts with it.
void test_a_solicitation_that_did_not_go_out_is_due_again(void)
{
    bind_cfg(work_a, &g_cfg_three);
    start_at(work_a, g_global, 1000u, EMBED_FALSE, EMBED_FALSE, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, unsent(g_global), "no solicitation came yet");
    embed_u32 at = 1000u;
    for (unsigned nth = 0u; nth < 3u; nth++)
    {
        for (unsigned lost = 0u; lost < 2u; lost++)
        {
            tick_at(work_a, at);
            TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, unsent(g_global));
            TEST_ASSERT_EQUAL_UINT8(nth, IO(work_a)->sent);
            TEST_ASSERT_EQUAL_UINT32(0u, wait_at(at));
            at += 5000u;
        }
        tick_at(work_a, at);
        TEST_ASSERT_TRUE(IO(work_a)->owe.ns);
        TEST_ASSERT_EQUAL_UINT8(nth + 1u, IO(work_a)->sent);
        TEST_ASSERT_EQUAL_UINT32(1000u, wait_at(at));
        at += 1000u;
    }
    tick_at(work_a, at);
    TEST_ASSERT_TRUE(IO(work_a)->verdict.unique);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, unsent(g_global), "the test is over");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, unsent(g_global2));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, unsent(EMBED_NULL));
    Dad.unsent(EMBED_NULL);
    arm(work_a, WORK_A_BYTES);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, unsent(g_global));
}
