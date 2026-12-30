// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for dhcp4, modeled on test_phy. It tests the CONTRACT, not the protocol:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two lease machines share not one byte
//   4. a canary past IDEMIP_DHCP4_BORROW proves nothing wrote outside the map
//   5. the published offsets are ordered, aligned and inside the borrow
//   6. clear leaves every region zeroed, and an unbound borrow is refused
//
// The behavior cases below it walk the RFC 2131 sec 4.4 Figure 5 machine. Neither RFC 2131 nor
// RFC 2132 prints a byte vector for a whole DHCP message: RFC 2131 Figure 1 is a field layout,
// Figures 3, 4 and 5 are timelines, and Tables 1, 2, 4 and 5 name fields and options rather than
// octets. What both RFCs do print in octets is the magic cookie ("63.82.53.63", RFC 2132 sec 2) and
// every option's Code/Len diagram (sec 3.3, sec 3.5, sec 3.8, sec 9.1 through sec 9.14), so those are
// the vectors used here and the rest are the properties the text states.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/dhcp/dhcp4.h"
#include "src/md5.h"

#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each
// so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_DHCP4_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_DHCP4_BORROW + 16))
static embed_u8 *work_b;

static const embed_u8 g_mac_a[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0A};
static const embed_u8 g_mac_b[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0B};

// RFC 9915 sec 11.4, a DUID-LL: type 3, hardware type 1, then the link-layer address. One DUID for
// both interfaces, as RFC 4361 sec 6.1 asks, and a different IAID on each.
static const embed_u8 g_duid[10] = {0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0A};
#define IAID_A 0x01020304u
#define IAID_B 0x0000000Bu

// RFC 2131 sec 2, Table 1: 'htype' is an ARP hardware type, '1' = 10mb ethernet, and 'hlen' is 6 for
// it.
static const IdemIpDhcp4Cfg g_cfg_a = {.chaddr = g_mac_a,
                                       .duid = g_duid,
                                       .lease_s = 7200u,
                                       .iaid = IAID_A,
                                       .duid_len = EMBED_SIZEOF(g_duid),
                                       .netif = 0u,
                                       .htype = 1u,
                                       .hlen = 6u,
                                       .broadcast = EMBED_TRUE};
static const IdemIpDhcp4Cfg g_cfg_b = {.chaddr = g_mac_b,
                                       .duid = g_duid,
                                       .lease_s = 3600u,
                                       .iaid = IAID_B,
                                       .duid_len = EMBED_SIZEOF(g_duid),
                                       .netif = 1u,
                                       .htype = 1u,
                                       .hlen = 6u,
                                       .broadcast = EMBED_FALSE};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_DHCP4_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_DHCP4_BORROW));
    Dhcp4.clear(w);
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_DHCP4_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_DHCP4_BORROW");
    }
}

// The random word of each message that comes in. This one gives the middle of each span.
#define RAND_MIDDLE 0x80008000u
static embed_u32 g_rand;

void setUp(void)
{
    g_rand = RAND_MIDDLE;
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_dhcp4);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_dhcp4);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

static void bind_ok(embed_u8 *w, const IdemIpDhcp4Cfg *cfg)
{
    IDEMIP_DHCP4_IO(w)->bind_args.cfg = cfg;
    Dhcp4.bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(w)->status);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    Dhcp4.clear(EMBED_NULL);
    Dhcp4.bind(EMBED_NULL);
    Dhcp4.start(EMBED_NULL);
    Dhcp4.stop(EMBED_NULL);
    Dhcp4.input(EMBED_NULL);
    Dhcp4.build(EMBED_NULL);
    Dhcp4.tick(EMBED_NULL);
    Dhcp4.release(EMBED_NULL);
    Dhcp4.decline(EMBED_NULL);
    Dhcp4.inform(EMBED_NULL);
    TEST_PASS();
}

// The map is public, so a reader can see every region without opening the .c. It has to be ordered,
// aligned, and inside the borrow.
void test_the_published_offsets_are_ordered_and_fit(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DHCP4_OFF_IO);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_OFF_IO + EMBED_SIZEOF(Dhcp4Io) <= IDEMIP_DHCP4_OFF_CTX);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_OFF_CTX < IDEMIP_DHCP4_BORROW);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DHCP4_OFF_CTX % IDEMIP_ALIGN);
}

// The operand block is at its published offset in the caller's bytes and nowhere else.
void test_the_io_macro_lands_on_the_published_offset(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_DHCP4_OFF_IO, IDEMIP_DHCP4_IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_DHCP4_OFF_IO, IDEMIP_DHCP4_IO(work_b));
}

// clear zeroes the whole borrow, so a machine restarts from the INIT of RFC 2131 sec 4.4.1.
void test_clear_zeroes_the_regions(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xA5, .bytes = IDEMIP_DHCP4_BORROW);
    Dhcp4.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);

    // The mark that clear leaves is the last word of the context, and each other octet is zero.
    embed_u32 marked = 0u;
    for (embed_word i = IDEMIP_DHCP4_OFF_CTX; i < IDEMIP_DHCP4_BORROW; i++)
    {
        marked += (work_a[i] != 0u) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(EMBED_SIZEOF(embed_u32), marked, "clear left an octet set");
    TEST_ASSERT_NULL(IDEMIP_DHCP4_IO(work_a)->bind_args.cfg);
    TEST_ASSERT_NULL(IDEMIP_DHCP4_IO(work_a)->input_args.msg);
    TEST_ASSERT_NULL(IDEMIP_DHCP4_IO(work_a)->build_args.out);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->xid);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP4_IO(work_a)->len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
}

// Clearing one machine does not touch the other's bytes.
void test_clear_touches_one_borrow_only(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xA5, .bytes = IDEMIP_DHCP4_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b, .val = 0xA5, .bytes = IDEMIP_DHCP4_BORROW);
    Dhcp4.clear(work_a);

    for (embed_word i = 0; i < IDEMIP_DHCP4_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xA5u, work_b[i], "clearing one borrow wrote into the other");
    }
}

// The borrow IS the interface, and the operand block is in it, so two lease machines share no byte at
// all. This is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &g_cfg_a;
    IDEMIP_DHCP4_IO(work_b)->bind_args.cfg = &g_cfg_b;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = 0x11223344u;
    IDEMIP_DHCP4_IO(work_b)->start_args.xid = 0x55667788u;

    // Setting b's operands did not disturb a's.
    TEST_ASSERT_EQUAL_PTR(&g_cfg_a, IDEMIP_DHCP4_IO(work_a)->bind_args.cfg);
    TEST_ASSERT_EQUAL_HEX32(0x11223344u, IDEMIP_DHCP4_IO(work_a)->start_args.xid);
    TEST_ASSERT_EQUAL_PTR(&g_cfg_b, IDEMIP_DHCP4_IO(work_b)->bind_args.cfg);
    TEST_ASSERT_EQUAL_HEX32(0x55667788u, IDEMIP_DHCP4_IO(work_b)->start_args.xid);

    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.bind(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_b)->status);

    // And a's result is still a's after b's call.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0x11223344u, IDEMIP_DHCP4_IO(work_a)->start_args.xid);
}

// An entry is a function of its borrow alone, so a call that fails on one borrow cannot change what
// the other reports. This is the determinism the design is named for.
void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    bind_ok(work_a, &g_cfg_a);

    IDEMIP_DHCP4_IO(work_b)->bind_args.cfg = EMBED_NULL;
    Dhcp4.bind(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_b)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_PTR(&g_cfg_a, IDEMIP_DHCP4_IO(work_a)->bind_args.cfg);

    // Binding a again, on the same bytes, reports the same thing.
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
}

// Zeroed, never bound: every entry that needs the configuration must refuse rather than run without
// one.
void test_unbound_borrow_refuses_work(void)
{
    Dhcp4.start(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.release(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.decline(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// A cleared borrow is not a bound one: clear reports OK and leaves the machine unconfigured.
void test_clear_does_not_bind(void)
{
    Dhcp4.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// --- bind --------------------------------------------------------------------

void test_bind_refuses_null_cfg(void)
{
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = EMBED_NULL;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// RFC 2131 sec 2 gives 'chaddr' 16 octets and 'hlen' counts how many carry the address, so 0 and 17
// are both outside it, and the address itself has to be there.
void test_bind_refuses_an_unusable_cfg(void)
{
    IdemIpDhcp4Cfg bad = g_cfg_a;
    bad.chaddr = EMBED_NULL;
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &bad;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "a cfg with no chaddr was accepted");

    bad = g_cfg_a;
    bad.hlen = 0u;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "hlen 0 was accepted");

    bad = g_cfg_a;
    bad.hlen = (embed_u8)(IDEMIP_DHCP4_CHADDR_LEN + 1u);
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "hlen past chaddr was accepted");

    bad = g_cfg_a;
    bad.netif = (embed_u8)IDEMIP_NETIF_COUNT;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status,
                                  "an interface index past the count was accepted");
}

#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
// RFC 4361 sec 6.1: the client "MUST send a 'client identifier' option containing" an IAID and a DUID,
// and RFC 9915 sec 11.1 gives the DUID its 2-octet type code, then 1 to 128 octets.
void test_bind_refuses_a_cfg_without_a_usable_duid(void)
{
    IdemIpDhcp4Cfg bad = g_cfg_a;
    bad.duid = EMBED_NULL;
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &bad;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "a cfg with no DUID was accepted");

    bad = g_cfg_a;
    bad.duid_len = (embed_u16)(IDEMIP_DHCP4_DUID_MIN - 1u);
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status,
                                  "a DUID of a type code alone was accepted");

    static const embed_u8 wide[IDEMIP_DHCP4_DUID_MAX + 1u] = {0x00, 0x04};
    bad = g_cfg_a;
    bad.duid = wide;
    bad.duid_len = (embed_u16)EMBED_SIZEOF(wide);
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "a DUID past 130 octets was accepted");

    bad.duid_len = (embed_u16)IDEMIP_DHCP4_DUID_MAX;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status, "a DUID of 130 octets was refused");
}
#endif

void test_bind_accepts_a_complete_cfg(void)
{
    bind_ok(work_a, &g_cfg_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
}

// --- the wire constants ------------------------------------------------------

// The states of RFC 2131 sec 4.4, Figure 5, are distinct and INIT is the zero one, so a cleared
// borrow is in the state sec 4.4.1 begins in.
void test_the_states_of_figure_5_are_distinct(void)
{
    TEST_ASSERT_EQUAL_INT(0, IDEMIP_DHCP4_INIT);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_SELECTING != IDEMIP_DHCP4_REQUESTING);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_BOUND != IDEMIP_DHCP4_RENEWING);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_RENEWING != IDEMIP_DHCP4_REBINDING);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_INIT_REBOOT != IDEMIP_DHCP4_REBOOTING);
}

// RFC 2132 sec 9.6 prints the option 53 values, and RFC 2131 sec 4.1 the two ports.
void test_the_message_types_and_ports_are_as_the_rfc_prints_them(void)
{
    TEST_ASSERT_EQUAL_INT(1, IDEMIP_DHCP4_DISCOVER);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_DHCP4_OFFER);
    TEST_ASSERT_EQUAL_INT(3, IDEMIP_DHCP4_REQUEST);
    TEST_ASSERT_EQUAL_INT(4, IDEMIP_DHCP4_DECLINE);
    TEST_ASSERT_EQUAL_INT(5, IDEMIP_DHCP4_ACK);
    TEST_ASSERT_EQUAL_INT(6, IDEMIP_DHCP4_NAK);
    TEST_ASSERT_EQUAL_INT(7, IDEMIP_DHCP4_RELEASE);
    TEST_ASSERT_EQUAL_INT(8, IDEMIP_DHCP4_INFORM);
    TEST_ASSERT_EQUAL_UINT(67u, IDEMIP_DHCP4_PORT_SERVER);
    TEST_ASSERT_EQUAL_UINT(68u, IDEMIP_DHCP4_PORT_CLIENT);
    TEST_ASSERT_EQUAL_HEX32(0x63825363u, IDEMIP_DHCP4_MAGIC_COOKIE);
    TEST_ASSERT_EQUAL_UINT(240u, IDEMIP_DHCP4_FIXED_LEN);
}

// =============================================================================
// The RFC 2131 sec 4.4 machine
// =============================================================================

// One received message, built the way a server would. RFC 2131 sec 2, Table 1: 'op' 2 is BOOTREPLY,
// 'htype' 1 is 10mb ethernet and 'hlen' is 6 for it.
static embed_u8 g_msg[IDEMIP_DHCP4_MSG_MIN];
static embed_word g_msg_at;  // where the next option goes
static embed_word g_msg_len; // what input is told the message spans

// The buffer build writes into, and a canary past what a message may span.
static embed_u8 g_out[IDEMIP_DHCP4_MSG_MIN];

#define XID_A 0x3903F326u    // an arbitrary transaction id, the same in every message of one exchange
#define IP_OFFER 0xC0A80164u // 192.168.1.100
#define IP_MASK 0xFFFFFF00u  // 255.255.255.0
#define IP_ROUTER 0xC0A80101u
#define IP_SERVER 0xC0A801FEu
#define IP_DNS1 0xC0A80102u
#define IP_DNS2 0x08080808u
#define IP_BROADCAST 0xFFFFFFFFu

static void put32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)(v >> 16);
    p[2] = (embed_u8)(v >> 8);
    p[3] = (embed_u8)v;
}

static embed_u32 get32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

static embed_u16 get16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | (embed_u16)p[1]);
}

// The fixed part of a reply, then the RFC 2132 sec 9.6 message type option.
static void msg_begin(embed_u32 xid, embed_u32 yiaddr, embed_u8 type, const embed_u8 *chaddr)
{
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    g_msg[IDEMIP_DHCP4_MSG_OFF_OP] = IDEMIP_DHCP4_OP_BOOTREPLY;
    g_msg[IDEMIP_DHCP4_MSG_OFF_HTYPE] = 1u;
    g_msg[IDEMIP_DHCP4_MSG_OFF_HLEN] = 6u;
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_XID, xid);
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_YIADDR, yiaddr);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_msg + IDEMIP_DHCP4_MSG_OFF_CHADDR, .at = chaddr, .size = 6);
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_COOKIE, IDEMIP_DHCP4_MAGIC_COOKIE);
    g_msg_at = IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    g_msg[g_msg_at++] = IDEMIP_DHCP4_OPT_MSG_TYPE;
    g_msg[g_msg_at++] = 1u;
    g_msg[g_msg_at++] = type;
    g_msg_len = IDEMIP_DHCP4_MSG_BOOTP_MIN;
}

// RFC 2132 sec 2: a tag octet, a length octet, then that many data octets.
static void msg_opt(embed_u8 code, embed_u8 len, const embed_u8 *v)
{
    g_msg[g_msg_at++] = code;
    g_msg[g_msg_at++] = len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_msg + g_msg_at, .at = v, .size = len);
    g_msg_at += len;
}

static void msg_opt32(embed_u8 code, embed_u32 v)
{
    embed_u8 b[4];
    put32(b, v);
    msg_opt(code, 4u, b);
}

static const embed_u8 g_nak_type[1] = {(embed_u8)IDEMIP_DHCP4_NAK};

static void msg_end(void)
{
    g_msg[g_msg_at++] = IDEMIP_DHCP4_OPT_END;
}

static void feed(embed_u8 *w)
{
    IDEMIP_DHCP4_IO(w)->input_args.rand = g_rand;
    IDEMIP_DHCP4_IO(w)->input_args.msg = g_msg;
    IDEMIP_DHCP4_IO(w)->input_args.len = g_msg_len;
    IDEMIP_DHCP4_IO(w)->input_args.src = IP_SERVER;
    Dhcp4.input(w);
}

// One option of a built message, or EMBED_NULL. Walks it the way RFC 2132 sec 2 describes.
static const embed_u8 *opt_find(const embed_u8 *m, embed_word len, embed_u8 code, embed_u8 *olen)
{
    embed_word i = IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    while (i < len)
    {
        embed_u8 c = m[i];
        if (c == IDEMIP_DHCP4_OPT_END)
        {
            return EMBED_NULL;
        }
        if (c == IDEMIP_DHCP4_OPT_PAD)
        {
            i++;
            continue;
        }
        if ((i + 2u) > len)
        {
            return EMBED_NULL;
        }
        embed_u8 n = m[i + 1u];
        if (c == code)
        {
            if (olen)
            {
                *olen = n;
            }
            return m + i + 2u;
        }
        i = (embed_word)(i + (2u + (embed_word)n));
    }
    return EMBED_NULL;
}

static void tick_at(embed_u8 *w, embed_u32 now, embed_u32 rand)
{
    IDEMIP_DHCP4_IO(w)->tick_args.now_ms = now;
    IDEMIP_DHCP4_IO(w)->tick_args.rand = rand;
    Dhcp4.tick(w);
}

static void build_ok(embed_u8 *w)
{
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    IDEMIP_DHCP4_IO(w)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(w)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(w)->status);
}

static void start_at(embed_u8 *w, embed_u32 now, embed_u32 rand)
{
    IDEMIP_DHCP4_IO(w)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(w)->start_args.now_ms = now;
    IDEMIP_DHCP4_IO(w)->start_args.rand = rand;
    Dhcp4.start(w);
}

// bind, start, let the sec 4.4.1 delay pass, and send the DHCPDISCOVER. rand 0 draws the shortest
// delay the section allows, one second, so the timeline below is exact.
static void to_selecting(embed_u8 *w)
{
    bind_ok(w, &g_cfg_a);
    start_at(w, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(w)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(w)->state);
    tick_at(w, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(w)->status);
    build_ok(w);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, IDEMIP_DHCP4_IO(w)->msg_type);
}

// A DHCPOFFER carrying the sec 3.1 parameters, which moves SELECTING to REQUESTING.
static void offer_in(embed_u8 *w, embed_u32 lease_s)
{
    embed_u8 dns[8];
    put32(dns, IP_DNS1);
    put32(dns + 4, IP_DNS2);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_ROUTER, IP_ROUTER);
    msg_opt(IDEMIP_DHCP4_OPT_DNS_SERVER, 8u, dns);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, lease_s);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(w);
}

// --- RFC 2132 sec 2, the option encoding -------------------------------------

// A DHCPOFFER carrying everything sec 3.1 asks for, and one more option the caller chose.
static void offer_with(embed_u8 *w, embed_u8 code, embed_u8 len, const embed_u8 *v)
{
    embed_u8 dns[8];
    put32(dns, IP_DNS1);
    put32(dns + 4, IP_DNS2);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(code, len, v);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_ROUTER, IP_ROUTER);
    msg_opt(IDEMIP_DHCP4_OPT_DNS_SERVER, 8u, dns);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(w);
}

// RFC 2132 gives each option this client reads a length it must have: sec 3.3's mask is "4 octets",
// sec 3.5's router list and the server lists of sec 3.8 and sec 8.3 are each "a multiple of 4" and
// hold at least one address. sec 9.2's lease time, sec 9.7's server identifier and sec 9.11 and sec
// 9.12's T1 and T2 are four octets, and sec 9.3's overload and sec 9.6's message type are one. RFC
// 3442 gives option 121 5 octets at least, made of whole routes. The lengths hold for the option
// after RFC 3396 joins its instances. This client cannot read an option of any other length, so
// dhcp4_whole refuses the message and not only the option: half a message is not a configuration.
void test_an_option_of_the_wrong_length_discards_the_message(void)
{
    static const struct
    {
        embed_u8 code;
        embed_u8 len;
        const char *why;
    } rows[] = {
        {IDEMIP_DHCP4_OPT_SUBNET_MASK, 3u, "sec 3.3 makes the subnet mask four octets"},
        {IDEMIP_DHCP4_OPT_ROUTER, 6u, "sec 3.5 makes the router list a multiple of four"},
        {IDEMIP_DHCP4_OPT_DNS_SERVER, 6u, "sec 3.8 makes the server list a multiple of four"},
        {IDEMIP_DHCP4_OPT_NTP_SERVER, 6u, "sec 8.3 makes the NTP server list a multiple of four"},
        {IDEMIP_DHCP4_OPT_NTP_SERVER, 0u, "sec 8.3 gives the NTP server list a minimum length of 4"},
        {IDEMIP_DHCP4_OPT_ROUTES, 0u, "RFC 3442 gives option 121 a minimum length of 5"},
        {IDEMIP_DHCP4_OPT_ROUTES, 4u, "RFC 3442 ends a route with the router's 4 octets"},
        {IDEMIP_DHCP4_OPT_ROUTES, 7u, "RFC 3442 ends the option with a whole route"},
        {IDEMIP_DHCP4_OPT_ROUTES, 10u, "RFC 3442 gives a subnet mask a width of 32 at most"},
        {IDEMIP_DHCP4_OPT_LEASE_TIME, 3u, "sec 9.2 makes the lease time four octets"},
        {IDEMIP_DHCP4_OPT_OVERLOAD, 2u, "sec 9.3 makes the overload one octet"},
        {IDEMIP_DHCP4_OPT_OVERLOAD, 1u, "sec 9.3 leaves 0 out of the legal values"},
        {IDEMIP_DHCP4_OPT_MSG_TYPE, 2u, "sec 9.6 makes the message type one octet"},
        {IDEMIP_DHCP4_OPT_SERVER_ID, 3u, "sec 9.7 makes the server identifier four octets"},
        {IDEMIP_DHCP4_OPT_T1, 3u, "sec 9.11 makes T1 four octets"},
        {IDEMIP_DHCP4_OPT_T2, 3u, "sec 9.12 makes T2 four octets"},
    };

    for (embed_word r = 0; r < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); r++)
    {
        embed_u8 v[12];
        mmgr_buf_zero(v, EMBED_SIZEOF(v));
        if (rows[r].code == IDEMIP_DHCP4_OPT_OVERLOAD && rows[r].len == 1u)
        {
            v[0] = 0u; // sec 9.3's legal values are 1, 2 and 3
        }
        if (rows[r].code == IDEMIP_DHCP4_OPT_ROUTES && rows[r].len == 10u)
        {
            v[0] = 33u; // a width one past 32: 5 octets of subnet number and 4 of router follow it
        }
        Dhcp4.clear(work_a);
        to_selecting(work_a);
        offer_with(work_a, rows[r].code, rows[r].len, v);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state, rows[r].why);
    }
}

// RFC 3396 sec 4: "Any DHCP protocol agent that implements the mechanisms described in this document
// can assume that when it receives two options of the same type, it should concatenate them." Two
// whole copies of a fixed option join into twice its length, which RFC 2132 does not allow, so the
// message is discarded. A rogue copy cannot take the place of the first.
//
// RFC 3396 sec 7: "the decoding agent MUST reassemble the split option parts into a single object, and MUST NOT treat
// each split portion of the option as a separate object."
void test_two_whole_copies_of_a_fixed_option_discard_the_message(void)
{
    static const struct
    {
        embed_u8 code;
        embed_u8 len;
    } rows[] = {
        {IDEMIP_DHCP4_OPT_SUBNET_MASK, 4u}, {IDEMIP_DHCP4_OPT_LEASE_TIME, 4u}, {IDEMIP_DHCP4_OPT_SERVER_ID, 4u},
        {IDEMIP_DHCP4_OPT_T1, 4u},          {IDEMIP_DHCP4_OPT_T2, 4u},         {IDEMIP_DHCP4_OPT_MSG_TYPE, 1u},
    };
    static const embed_u8 v[4] = {2u, 0u, 0u, 0u};

    for (embed_word r = 0; r < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); r++)
    {
        Dhcp4.clear(work_a);
        to_selecting(work_a);
        msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
        msg_opt(rows[r].code, rows[r].len, v);
        msg_opt(rows[r].code, rows[r].len, v);
        msg_end();
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
    }

    // A second Message Type that is a DHCPNAK joins the first, and the Offer is not read as a NAK.
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_MSG_TYPE, 1u, g_nak_type);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 3396 sec 6: "Options can be split on any octet boundary", and the parts join in the order they
// appear. A list split inside an address, or into an empty part, is still the one list.
//
// RFC 3396 sec 1: "DHCP protocol agents MUST use this method whenever they receive a DHCP packet containing more than
// one occurrence of a certain type of option."
// RFC 3396 sec 4: "the agent MUST concatenate these separate instances of the same option in the way that we specify
// here."
// RFC 3396 sec 4: "an implementation which supports any concatenation-requiring option MUST be capable of concatenating
// received options for both concatenation-requiring and non-concatenation-requiring options."
// RFC 3396 sec 7: "When a decoding agent is scanning an incoming DHCP packet's option buffer and finds two or more
// options with the same option code, it MUST consider them to be split portions of an option as described in the
// preceding section."
// RFC 3396 sec 7: "it MUST treat the contents of that option as a single option, and the contents MUST be reassembled
// in the order that was described above under encoding agent behavior."
//
// RFC 3396 sec 7: "the decoding agent MUST reassemble the split option parts into a single object, and MUST NOT treat
// each split portion of the option as a separate object."
void test_a_list_split_into_parts_is_joined_into_one(void)
{
    static const embed_u8 empty[1] = {0u};
    embed_u8 dns[8];
    embed_u8 ntp[8];
    embed_u8 router[4];
    put32(dns, IP_DNS1);
    put32(dns + 4, IP_DNS2);
    put32(ntp, IP_ROUTER);
    put32(ntp + 4, IP_DNS2);
    put32(router, IP_ROUTER);

    Dhcp4.clear(work_a);
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_DNS_SERVER, 4u, dns);
    msg_opt(IDEMIP_DHCP4_OPT_ROUTER, 0u, empty);
    msg_opt(IDEMIP_DHCP4_OPT_ROUTER, 2u, router);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_NTP_SERVER, 3u, ntp);
    msg_opt(IDEMIP_DHCP4_OPT_DNS_SERVER, 4u, dns + 4);
    msg_opt(IDEMIP_DHCP4_OPT_ROUTER, 2u, router + 2);
    msg_opt(IDEMIP_DHCP4_OPT_NTP_SERVER, 5u, ntp + 3);
    msg_end();
    feed(work_a);

    const Dhcp4Io *io = IDEMIP_DHCP4_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32(IP_ROUTER, io->router);
    TEST_ASSERT_EQUAL_UINT16(2u, io->dns_count);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS1, io->dns[0]);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS2, io->dns[1]);
    TEST_ASSERT_EQUAL_UINT16(2u, io->ntp_count);
    TEST_ASSERT_EQUAL_HEX32(IP_ROUTER, io->ntp[0]);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS2, io->ntp[1]);
}

// RFC 2132 sec 2: "All other options are variable-length with a length octet following the tag
// octet", and "The length octet is followed by 'length' octets of data". sec 3.2's end option is what
// marks where the list stops. A message whose option area runs out
// before an end option is one the walk reaches the end of: RFC 2131 sec 4.1 says nothing that makes a
// missing end fatal, and every option written before the edge was read, so the message stands. The
// octets after the last one written are zeros, which sec 3.1 makes pad options.
void test_an_option_area_that_ends_without_an_end_option_is_still_read(void)
{
    Dhcp4.clear(work_a);
    to_selecting(work_a);

    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    // No end option: the pads run to the edge of the area.
    feed(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state,
                                  "a message whose options run to the edge was discarded");
    TEST_ASSERT_EQUAL_UINT32(600u, IDEMIP_DHCP4_IO(work_a)->lease_s);
}

// The two ways an option can run off the end of the area it is in. A tag octet standing at the last
// one has no length octet behind it, and a length octet naming more octets than are left names data
// that is not there. sec 2's encoding cannot be read either way, so the message is discarded: half a
// message is not a configuration.
void test_an_option_running_off_the_end_of_the_area_discards_the_message(void)
{
    const embed_word option_bytes = (embed_word)IDEMIP_DHCP4_MSG_BOOTP_MIN - (embed_word)IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    static const struct
    {
        embed_word back;
        const char *why;
    } rows[] = {
        {1u, "a tag octet with no length octet behind it was read"},
        {2u, "a length naming octets that are not there was read"},
    };

    for (embed_word r = 0u; r < (EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0])); r++)
    {
        Dhcp4.clear(work_a);
        to_selecting(work_a);

        msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
        msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
        // A router option at the very edge: with one octet left it is a tag alone, and with two the
        // length it names runs past the area.
        const embed_word at = (embed_word)IDEMIP_DHCP4_MSG_OFF_OPTIONS + option_bytes - rows[r].back;
        g_msg[at] = IDEMIP_DHCP4_OPT_ROUTER;
        if (rows[r].back == 2u)
        {
            g_msg[at + 1u] = 4u;
        }
        feed(work_a);

        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state, rows[r].why);
    }
}

// RFC 2131 sec 4.1: "The 'file' field MUST be interpreted next (if the 'option overload' option
// indicates that the 'file' field contains DHCP options), followed by the 'sname' field." Options in
// either field are read the same way as the ones in the option area, so an option that runs off the
// end of either field discards the message just as one in the option area does.
//
// RFC 2131 sec 4.1: "Any individual option in the 'options', 'sname' and 'file' fields MUST be entirely contained in
// that field."
//
// RFC 3396 sec 5: "Options MUST NOT be stored in the aggregate option buffer in such a way that they cross either
// boundary between the three fields in the aggregate buffer."
void test_an_option_running_off_the_end_of_an_overloaded_field_discards_the_message(void)
{
    static const struct
    {
        embed_u8 overload;
        embed_word at;
        embed_word span;
        const char *why;
    } rows[] = {
        {1u, (embed_word)IDEMIP_DHCP4_MSG_OFF_FILE, 128u, "an option past the end of the file field was read"},
        {2u, (embed_word)IDEMIP_DHCP4_MSG_OFF_SNAME, 64u, "an option past the end of the sname field was read"},
    };

    for (embed_word r = 0u; r < (EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0])); r++)
    {
        Dhcp4.clear(work_a);
        to_selecting(work_a);

        msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
        msg_opt(IDEMIP_DHCP4_OPT_OVERLOAD, 1u, &rows[r].overload);
        msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
        msg_end();
        // A router option in the overloaded field whose length runs past the field's own end.
        g_msg[rows[r].at + rows[r].span - 2u] = IDEMIP_DHCP4_OPT_ROUTER;
        g_msg[rows[r].at + rows[r].span - 1u] = 4u;
        feed(work_a);

        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state, rows[r].why);

        // The same message with no option there is an offer.
        g_msg[rows[r].at + rows[r].span - 2u] = IDEMIP_DHCP4_OPT_PAD;
        g_msg[rows[r].at + rows[r].span - 1u] = IDEMIP_DHCP4_OPT_END;
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    }
}

// sec 3.1: "The pad option can be used to cause subsequent fields to align on word boundaries", and
// "The code for the pad option is 0, and its length is 1 octet" - one octet in all, so no length or
// value follows it. sec 2 skips an option this client does not read by that option's own length
// octet. Both leave the message readable, so the Offer is taken.
void test_a_pad_and_an_unread_option_are_stepped_over(void)
{
    const embed_u8 junk[3] = {0xAAu, 0xBBu, 0xCCu};

    Dhcp4.clear(work_a);
    to_selecting(work_a);
    offer_with(work_a, IDEMIP_DHCP4_OPT_PAD, 0u, junk); // len 0 writes no value: a bare pad tag
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state,
                                  "a pad octet stopped the walk");

    Dhcp4.clear(work_a);
    to_selecting(work_a);
    offer_with(work_a, 250u, 3u, junk); // 250 is site-specific, and nothing here reads it
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state,
                                  "an option this client does not read stopped the walk");
}

// bind through BOUND on a lease of @p lease_s seconds, the DHCPREQUEST going out at 1000 ms so every
// sec 4.4.5 deadline below is measured from there.
static void to_bound(embed_u8 *w, embed_u32 lease_s)
{
    to_selecting(w);
    offer_in(w, lease_s);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(w)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(w)->state);
    build_ok(w);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(w)->msg_type);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_ROUTER, IP_ROUTER);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, lease_s);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(w)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(w)->state);
}

// sec 4.4.5: "In both RENEWING and REBINDING states, if the client receives no response to its
// DHCPREQUEST message, the client SHOULD wait one-half of the remaining time until T2 (in RENEWING
// state) and one-half of the remaining lease time (in REBINDING state), down to a minimum of 60
// seconds, before retransmitting the DHCPREQUEST message." The floor is what this reads: a lease
// whose T2 is close enough that half the time left to it is under sixty seconds still waits sixty.
void test_the_renewal_interval_is_floored_at_sixty_seconds(void)
{
    // T1 is half the lease and T2 seven-eighths of it, so at 170 seconds there are 30 left and half
    // of that is well under the floor.
    Dhcp4.clear(work_a);
    to_bound(work_a, 200u);
    tick_at(work_a, 1000u + (100u * 1000u), 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state, "T1 was not reached");
    build_ok(work_a);

    tick_at(work_a, 1000u + (170u * 1000u), 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state,
                                  "an interval under the floor retired the lease early");
    // Sixty seconds on from that retransmission is where the next one is due, not the fifteen half
    // the time left would have given.
    tick_at(work_a, 1000u + (175u * 1000u), 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state,
                                  "the lease moved on before its next deadline");
}

// RFC 2131 Table 1 puts "htype" - "Hardware address type, see ARP section in 'Assigned Numbers' RFC;
// e.g., '1' = 10mb ethernet" - and "hlen" - "Hardware address length" - beside the address the reply
// is matched on. A reply naming another kind of hardware is not this client's reply whatever the
// address octets say, so the pair is read before them.
void test_a_reply_naming_another_hardware_type_or_length_is_discarded(void)
{
    static const struct
    {
        embed_word at;
        embed_u8 to;
        const char *why;
    } rows[] = {
        {(embed_word)IDEMIP_DHCP4_MSG_OFF_HTYPE, 6u, "a reply of another hardware type was taken"},
        {(embed_word)IDEMIP_DHCP4_MSG_OFF_HLEN, 8u, "a reply of another hardware length was taken"},
    };

    for (embed_word r = 0u; r < (EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0])); r++)
    {
        Dhcp4.clear(work_a);
        to_selecting(work_a);
        msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
        msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
        msg_end();
        g_msg[rows[r].at] = rows[r].to;
        feed(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state, rows[r].why);
    }
}

// sec 4.4.3: "The client then unicasts the DHCPINFORM to the DHCP server if it knows the server's
// address, otherwise it broadcasts the message to the limited (all 1s) broadcast address." sec 4.1
// states where that address comes from: "DHCP clients MUST use the IP address provided in the 'server
// identifier' option for any unicast requests". A client that has none broadcasts; one that learnt a
// server identifier from the answer to an earlier DHCPINFORM sends the next one there.
void test_an_inform_goes_to_the_server_the_last_answer_named(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 0u;
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(IP_BROADCAST, IDEMIP_DHCP4_IO(work_a)->dst,
                                    "a client that knows no server does not unicast");

    // The answer names the server, which is what sec 4.1 has the next unicast go to.
    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);

    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A + 1u;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 1000u;
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_INFORM, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->dst,
                                    "an inform went somewhere other than the server it knows");
}

// Every entry that acts on a lease reads the machine's state and the two things Table 5 makes
// required of the message it would send. RFC 2131 sec 4.4.6 sends a DHCPRELEASE only where the client
// "no longer requires use of its assigned network address", so a machine holding none has none to
// give up; sec 3.1 point 5 sends a DHCPDECLINE only after the DHCPACK the check follows; and
// sec 4.4.3's DHCPINFORM is for a client whose address came "through some other means", so it runs no
// other exchange. Each is ERR: no later tick makes a machine in the wrong state the right one.
void test_release_decline_and_inform_each_refuse_what_no_tick_fixes(void)
{
    // Nothing bound: no state, no server identifier, no address.
    Dhcp4.clear(work_a);
    bind_ok(work_a, &g_cfg_a);
    Dhcp4.release(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "a lease that is not held was given up");
    Dhcp4.decline(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status,
                                  "an address that was never acknowledged was declined");

    // Bound, and both of them take it.
    Dhcp4.clear(work_a);
    to_bound(work_a, 600u);
    Dhcp4.decline(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status, "a bound address could not be declined");

    Dhcp4.clear(work_a);
    to_bound(work_a, 600u);
    Dhcp4.release(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status, "a bound lease could not be given up");

    // And an inform out of a machine that is running an exchange of its own.
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 2000u;
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status,
                                  "an inform went out of a machine already looking for a lease");

    // An inform with no externally configured address to put in 'ciaddr'.
    Dhcp4.clear(work_a);
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = 0u;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 0u;
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status,
                                  "an inform went out with no address to ask about");
}

// sec 4.1: "DHCP messages broadcast by a client prior to that client obtaining its IP address must
// have the source address field in the IP header set to 0." A message the machine owes but has no
// server to unicast to cannot be built at all - sec 4.1 also requires that "DHCP clients MUST use the
// IP address provided in the 'server identifier' option for any unicast requests", and there is none.
void test_a_unicast_owed_with_no_server_to_send_it_to_cannot_be_built(void)
{
    Dhcp4.clear(work_a);
    to_bound(work_a, 600u);
    Dhcp4.release(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);

    // The server identifier goes, which is what the build reads to address the DHCPRELEASE.
    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status,
                                  "a release with a server to send to could not be built");
}

// RFC 2131 sec 3.3 of a lease time: a value of zero names no duration, the way 0xffffffff names an
// endless one, and sec 4.4.5 measures T1 and T2 as fractions of the lease - so neither runs at all
// for a lease that names no time. And RFC 2132 sec 9.2's option is what carries it: a DHCPACK that
// omits it names no new duration, so what the client is holding stands.
void test_a_lease_of_no_duration_runs_no_t1_and_no_t2(void)
{
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    offer_in(work_a, 600u);
    build_ok(work_a);

    // A DHCPACK carrying a lease time of zero.
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 0u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_DHCP4_IO(work_a)->t1_s, "a lease of no duration ran a T1");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_DHCP4_IO(work_a)->t2_s, "a lease of no duration ran a T2");
}

// The same DHCPACK with no lease option at all: sec 9.2's option is what names a new duration, and
// one that names none leaves the client holding what it had.
void test_an_acknowledgement_with_no_lease_option_keeps_the_duration_already_held(void)
{
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    offer_in(work_a, 600u);
    build_ok(work_a);

    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(600u, IDEMIP_DHCP4_IO(work_a)->lease_s,
                                     "an acknowledgement naming no duration changed the one held");
}

// sec 4.1 gives every client message a retransmission deadline, and a tick before one is due has
// nothing to send: the machine stays where it is and reports BUSY rather than sending the message
// again early.
void test_a_tick_before_the_deadline_sends_nothing(void)
{
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    offer_in(work_a, 600u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    build_ok(work_a);
    tick_at(work_a, 1001u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                  "a retransmission went out before its deadline");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 2131 sec 4.1 reads the option area first "so that any 'option overload' options may be
// interpreted", then the file field, then sname. A value of three sends the walk into both. RFC 3396
// sec 4 joins two overload options into one of two octets, which sec 9.3 does not allow, so that
// message is discarded. An overload option inside an overloaded field is not read: only the
// 'options' field says which fields hold options.
void test_an_overload_naming_both_fields_is_read_once(void)
{
    static const embed_u8 both[1] = {3u};
    static const embed_u8 sname_only[1] = {2u};

    Dhcp4.clear(work_a);
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_OVERLOAD, 1u, both);
    msg_opt(IDEMIP_DHCP4_OPT_OVERLOAD, 1u, sname_only);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status,
                                  "two overload options were not joined into one of a bad length");

    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_OVERLOAD, 1u, both);
    msg_end();
    // An overload option of a bad value in 'file' is stepped over.
    g_msg[IDEMIP_DHCP4_MSG_OFF_FILE + 6u] = IDEMIP_DHCP4_OPT_OVERLOAD;
    g_msg[IDEMIP_DHCP4_MSG_OFF_FILE + 7u] = 1u;
    g_msg[IDEMIP_DHCP4_MSG_OFF_FILE + 8u] = 0u;
    // The lease and the server identifier live in the two overloaded fields, which is what the
    // overload option is for. The rest of each field is zeros, which sec 3.1 makes pad options.
    g_msg[IDEMIP_DHCP4_MSG_OFF_FILE] = IDEMIP_DHCP4_OPT_LEASE_TIME;
    g_msg[IDEMIP_DHCP4_MSG_OFF_FILE + 1u] = 4u;
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_FILE + 2u, 600u);
    g_msg[IDEMIP_DHCP4_MSG_OFF_SNAME] = IDEMIP_DHCP4_OPT_SERVER_ID;
    g_msg[IDEMIP_DHCP4_MSG_OFF_SNAME + 1u] = 4u;
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_SNAME + 2u, IP_SERVER);
    feed(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state,
                                  "the options in the two overloaded fields were not read");
    TEST_ASSERT_EQUAL_UINT32(600u, IDEMIP_DHCP4_IO(work_a)->lease_s);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->server_id);
}

// RFC 1542 sec 2.1: "The following consistency checks SHOULD be performed on BOOTP messages". A message of 299 octets
// does not have the minimal header of 300 octets, and one of 300 has it.
//
// RFC 1542 sec 2.1: "are larger than the minimum size specified by [1] MUST also be accepted."
// RFC 1542 sec 2.1: "BOOTP messages not meeting these consistency checks MUST be silently discarded."
void test_a_message_short_of_the_bootp_header_is_discarded(void)
{
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    g_msg_len = 299u;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
    g_msg_len = 300u;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// A call with no message to read has nothing to read on a later tick either, so it is ERR and not
// BUSY - the same answer a message shorter than sec 2's fixed part gets.
void test_input_with_no_message_is_refused(void)
{
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    IDEMIP_DHCP4_IO(work_a)->input_args.msg = EMBED_NULL;
    IDEMIP_DHCP4_IO(work_a)->input_args.len = (embed_word)IDEMIP_DHCP4_MSG_BOOTP_MIN;
    IDEMIP_DHCP4_IO(work_a)->input_args.src = IP_SERVER;
    Dhcp4.input(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "a call with no message was read");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// --- sec 4.4.1, INIT to SELECTING --------------------------------------------

// sec 4.4.1: "The client SHOULD wait a random time between one and ten seconds to desynchronize the
// use of DHCP at startup." Nothing is owed until it passes, so build has nothing to give.
void test_start_owes_nothing_until_the_section_441_delay_passes(void)
{
    bind_ok(work_a, &g_cfg_a);
    start_at(work_a, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);

    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                  "a message was owed before the sec 4.4.1 delay passed");
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP4_IO(work_a)->len);

    tick_at(work_a, 999u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
    tick_at(work_a, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, IDEMIP_DHCP4_IO(work_a)->msg_type);
}

// The delay lands inside the one-to-ten-second span for every word it is drawn from: a tick one
// millisecond before one second never fires it, and a tick at ten seconds always has.
void test_the_start_delay_lands_between_one_and_ten_seconds(void)
{
    for (embed_u32 i = 0; i < 64u; i++)
    {
        embed_u32 rand = (i * 0x9E3779B9u) ^ (i << 17);
        arm(work_a, WORK_A_BYTES);
        bind_ok(work_a, &g_cfg_a);
        start_at(work_a, 0u, rand);
        tick_at(work_a, IDEMIP_DHCP4_START_DELAY_MIN_MS - 1u, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                      "the sec 4.4.1 delay fired inside one second");
        tick_at(work_a, IDEMIP_DHCP4_START_DELAY_MAX_MS, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status,
                                      "the sec 4.4.1 delay outlasted ten seconds");
    }
}

// A machine already running an exchange is not restarted by start: sec 4.4 gives every state its own
// exchange, and stop is what returns one to INIT.
void test_start_is_refused_while_a_transaction_runs(void)
{
    to_selecting(work_a);
    start_at(work_a, 2000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// --- sec 4.1 and Table 5, what a DHCPDISCOVER carries ------------------------

// Table 5's DHCPDISCOVER column: 'op' BOOTREQUEST, 'hops' 0, 'yiaddr', 'siaddr' and 'giaddr' 0,
// 'ciaddr' 0, 'chaddr' the client's hardware address, and the server identifier MUST NOT appear.
//
// RFC 1542 sec 2.3: "in the 'chaddr' field SHOULD be the same as the ordering used for the ARP protocol"
// RFC 1542 sec 3.3: "the client SHOULD set the 'ciaddr' field to 0.0.0.0."
// RFC 1542 sec 3.4: "A BOOTP client MUST set the 'giaddr' field to zero (0.0.0.0) in all BOOTREQUEST messages it
// generates."
// RFC 1542 sec 3.5: "It is RECOMMENDED that a BOOTP client always fill the first four octets of the 'vend' (vendor
// information) field" RFC 1542 sec 3.5: "A BOOTP client SHOULD do this even if it has no special information to
// communicate to the BOOTP server" RFC 1542 sec 3.5: "a BOOTP client SHOULD use the dotted decimal value 99.130.83.99"
// RFC 3442: "DHCP clients that support this option and that send a DHCP Parameter Request List option MUST request both
// this option and the Router option [4] in the DHCP Parameter Request List." RFC 3442: "The Classless Static Routes
// option code MUST appear in the parameter request list prior to both the Router option code and the Static Routes
// option code, if present."
void test_the_discover_carries_the_table_5_fields(void)
{
    to_selecting(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OP_BOOTREQUEST, g_out[IDEMIP_DHCP4_MSG_OFF_OP]);
    TEST_ASSERT_EQUAL_UINT8(1u, g_out[IDEMIP_DHCP4_MSG_OFF_HTYPE]);
    TEST_ASSERT_EQUAL_UINT8(6u, g_out[IDEMIP_DHCP4_MSG_OFF_HLEN]);
    TEST_ASSERT_EQUAL_UINT8(0u, g_out[IDEMIP_DHCP4_MSG_OFF_HOPS]);
    TEST_ASSERT_EQUAL_HEX32(XID_A, get32(g_out + IDEMIP_DHCP4_MSG_OFF_XID));
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_YIADDR));
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_SIADDR));
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_GIADDR));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_mac_a, g_out + IDEMIP_DHCP4_MSG_OFF_CHADDR, 6);

    // RFC 2132 sec 2 prints the cookie as "the 4 octet dotted decimal 99.130.83.99 (or hexadecimal
    // number 63.82.53.63) in network byte order".
    TEST_ASSERT_EQUAL_HEX8(0x63u, g_out[IDEMIP_DHCP4_MSG_OFF_COOKIE + 0u]);
    TEST_ASSERT_EQUAL_HEX8(0x82u, g_out[IDEMIP_DHCP4_MSG_OFF_COOKIE + 1u]);
    TEST_ASSERT_EQUAL_HEX8(0x53u, g_out[IDEMIP_DHCP4_MSG_OFF_COOKIE + 2u]);
    TEST_ASSERT_EQUAL_HEX8(0x63u, g_out[IDEMIP_DHCP4_MSG_OFF_COOKIE + 3u]);

    embed_u8 n = 0;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MSG_TYPE, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_UINT8(1u, n); // sec 9.6, "its length is 1"
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, v[0]);

    // sec 3.5: the client SHOULD say how large a message it accepts, and sec 9.10's minimum legal
    // value is 576.
    v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MAX_MSG_SIZE, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_UINT8(2u, n);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP4_MSG_MIN, get16(v));

    // sec 9.8: one octet per requested code, which are the options this client reads. RFC 3442 puts
    // option 121 before the Router option.
    v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_UINT8(5u, n);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_SUBNET_MASK, v[0]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_ROUTES, v[1]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_ROUTER, v[2]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_DNS_SERVER, v[3]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_NTP_SERVER, v[4]);

    // sec 9.2: the lease the client asks for, which g_cfg_a sets to 7200 seconds.
    v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_LEASE_TIME, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_UINT8(4u, n);
    TEST_ASSERT_EQUAL_UINT32(7200u, get32(v));

    // Table 5: "Server identifier ... MUST NOT" in a DHCPDISCOVER.
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, &n));
}

// RFC 2132 sec 9.10 has 576 as the least value of the option.
//
// RFC 3442: "clients implementing the Classless Static Route option SHOULD send a Maximum DHCP Message Size [4] option
// if the DHCP client's TCP/IP stack is capable of receiving larger IP datagrams." RFC 3442: "the client SHOULD set the
// value of this option to at least the MTU of the interface that the client is configuring."
void test_the_discover_says_how_large_a_message_the_interface_takes(void)
{
    static const embed_u16 mtu[4] = {0u, 575u, 1500u, 9000u};
    for (unsigned i = 0u; i < 4u; i++)
    {
        embed_u8 n = 0u;
        Dhcp4.clear(work_a);
        IDEMIP_DHCP4_IO(work_a)->build_args.mtu = mtu[i];
        to_selecting(work_a);
        const embed_u8 *const v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MAX_MSG_SIZE, &n);
        TEST_ASSERT_NOT_NULL(v);
        TEST_ASSERT_EQUAL_UINT8(2u, n);
        TEST_ASSERT_EQUAL_UINT16((i < 2u) ? IDEMIP_DHCP4_MSG_MIN : mtu[i], get16(v));
    }
}

// RFC 1542 sec 2.1: every BOOTP entity checks that the message is "large enough to contain the
// minimal BOOTP header of 300 octets (in the UDP data field)", and RFC 2132 sec 3.2 fills the octets
// past the end option with pad options.
//
// RFC 1542 sec 3.5: "the octet immediately following the magic cookie SHOULD be set to the 'End' tag (255) and the
// remaining octets of the 'vend' field SHOULD be set to zero."
void test_a_built_message_spans_the_minimal_bootp_header(void)
{
    to_selecting(work_a);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_DHCP4_MSG_BOOTP_MIN, IDEMIP_DHCP4_IO(work_a)->len);

    // RFC 2132 sec 2: a tag, then a length and that many octets, except the pad and the end. An octet
    // of 255 inside an option is data, as the type of the RFC 4361 client identifier is.
    embed_word end = 0;
    embed_word i = IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    while (i < IDEMIP_DHCP4_IO(work_a)->len)
    {
        if (g_out[i] == IDEMIP_DHCP4_OPT_END)
        {
            end = i;
            break;
        }
        i = (embed_word)(i + ((g_out[i] == IDEMIP_DHCP4_OPT_PAD) ? 1u : (2u + (embed_word)g_out[i + 1u])));
    }
    TEST_ASSERT_TRUE_MESSAGE(end != 0u, "the built message carries no sec 3.2 end option");
    for (embed_word pad = end + 1u; pad < IDEMIP_DHCP4_IO(work_a)->len; pad++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(IDEMIP_DHCP4_OPT_PAD, g_out[pad], "an octet past the end option is not a pad");
    }
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP4_PORT_SERVER, IDEMIP_DHCP4_IO(work_a)->dst_port);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP4_PORT_CLIENT, IDEMIP_DHCP4_IO(work_a)->src_port);
    TEST_ASSERT_EQUAL_HEX32(IP_BROADCAST, IDEMIP_DHCP4_IO(work_a)->dst);
}

// --- RFC 4361 and RFC 6842, the client identifier ---------------------------

// The RFC 4361 sec 6.1 client identifier with g_duid: type 255, the IAID, then the DUID.
static embed_u8 client_id_of(embed_u8 *v, embed_u32 iaid)
{
    v[0] = IDEMIP_DHCP4_CLIENT_ID_TYPE_DUID;
    put32(v + IDEMIP_DHCP4_CLIENT_ID_OFF_IAID, iaid);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = v + IDEMIP_DHCP4_CLIENT_ID_OFF_DUID, .at = g_duid,
               .size = EMBED_SIZEOF(g_duid));
    return (embed_u8)(IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + EMBED_SIZEOF(g_duid));
}

// The option 61 of the message in g_out against the identifier of @p iaid. With
// IDEMIP_ENABLE_DHCP4_CLIENT_ID off, the message carries none.
static void check_client_id(embed_u32 iaid)
{
    embed_u8 n = 0u;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_CLIENT_ID, &n);
    if (!IDEMIP_ENABLE_DHCP4_CLIENT_ID)
    {
        TEST_ASSERT_NULL_MESSAGE(v, "a client identifier went out with the feature off");
        return;
    }
    embed_u8 want[IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + EMBED_SIZEOF(g_duid)];
    const embed_u8 want_len = client_id_of(want, iaid);
    TEST_ASSERT_NOT_NULL_MESSAGE(v, "a client message went out without the RFC 4361 client identifier");
    TEST_ASSERT_EQUAL_UINT8(want_len, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, v, want_len);
}

// RFC 4361 sec 6.1: "DHCPv4 clients MUST send a 'client identifier' option containing an Identity
// Association Unique Identifier ... and a DHCP Unique Identifier". sec 6.3: "The client MUST use the
// same 'client identifier' option for all messages."
//
// RFC 4039 sec 3.1: "it MUST use the same 'client identifier' in the DHCPRELEASE message."
//
// RFC 4361 sec 6.1: "Such clients SHOULD also provide a means by which the operator can configure the DUID."
// RFC 4361 sec 6.4: "The client MUST explicitly provide a client identifier through the 'client identifier' option."
// RFC 4361 sec 6.4: "The DHCP client MUST NOT rely on the 'chaddr' field to identify it."
// RFC 4361 sec 6.4: "The client MUST include a unique identifier"
void test_every_message_carries_the_rfc_4361_client_identifier(void)
{
    to_selecting(work_a);
    check_client_id(IAID_A);
    offer_in(work_a, 600u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    check_client_id(IAID_A);
}

// RFC 6842 sec 3: "If the two client identifiers do not match, the client MUST silently discard the
// message." With the feature on, a reply that carries this client's own identifier is taken. With it
// off, this client sends none, so any identifier in a reply is one that does not match.
void test_a_reply_with_the_client_identifier_this_client_sends_matches_only_when_sent(void)
{
    embed_u8 v[IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + EMBED_SIZEOF(g_duid)];
    const embed_u8 len = client_id_of(v, IAID_A);
    to_selecting(work_a);
    offer_with(work_a, IDEMIP_DHCP4_OPT_CLIENT_ID, len, v);
    if (IDEMIP_ENABLE_DHCP4_CLIENT_ID)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    }
    else
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
    }
}

// RFC 6842 sec 3: "When a client receives a DHCP message containing a 'client identifier' option, the
// client MUST compare that client identifier to the one it is configured to send. If the two client
// identifiers do not match, the client MUST silently discard the message." Each row differs from the
// identifier of g_cfg_a in one place.
//
// RFC 6842 sec 3: "not sent by client) When a client receives a DHCP message containing a 'client identifier' option,
// the client MUST compare that client identifier to the one it is configured to send."
void test_a_reply_with_another_client_identifier_is_discarded(void)
{
    enum
    {
        ROW_TYPE,
        ROW_IAID,
        ROW_OTHER_IAID,
        ROW_DUID,
        ROW_LONGER,
        ROW_SHORTER,
        ROW_EMPTY,
        ROW_COUNT
    };
    static const char *const why[ROW_COUNT] = {
        "a type other than 255 was taken",         "an IAID one bit off was taken",
        "the IAID of another interface was taken", "a DUID one bit off was taken",
        "one octet past the DUID was taken",       "a DUID one octet short was taken",
        "an empty client identifier was taken",
    };
    for (int r = 0; r < ROW_COUNT; r++)
    {
        embed_u8 v[IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + EMBED_SIZEOF(g_duid) + 1u];
        embed_u8 len = client_id_of(v, (r == ROW_OTHER_IAID) ? IAID_B : IAID_A);
        v[len] = 0u;
        switch (r)
        {
        case ROW_TYPE:
            v[0] = 1u; // RFC 2132 sec 9.14, a hardware type in place of 255
            break;
        case ROW_IAID:
            v[IDEMIP_DHCP4_CLIENT_ID_OFF_IAID + 3u] ^= 1u;
            break;
        case ROW_DUID:
            v[len - 1u] ^= 1u;
            break;
        case ROW_LONGER:
            len++;
            break;
        case ROW_SHORTER:
            len--;
            break;
        case ROW_EMPTY:
            len = 0u;
            break;
        default:
            break;
        }
        Dhcp4.clear(work_a);
        to_selecting(work_a);
        offer_with(work_a, IDEMIP_DHCP4_OPT_CLIENT_ID, len, v);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, why[r]);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state, why[r]);
    }
}

#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
// RFC 3396 sec 4 has the receiver "concatenate" two options of the same type, so an identifier in two
// instances is the identifier whole.
void test_a_client_identifier_in_two_instances_is_compared_whole(void)
{
    embed_u8 v[IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + EMBED_SIZEOF(g_duid)];
    const embed_u8 len = client_id_of(v, IAID_A);
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_CLIENT_ID, 3u, v);
    msg_opt(IDEMIP_DHCP4_OPT_CLIENT_ID, (embed_u8)(len - 3u), v + 3u);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 3315 sec 9.1: a DUID "can be no more than 128 octets long (not including the type code)". The
// identifier with the widest DUID ends past the 300 octets of RFC 1542 sec 2.1, and the message ends
// at its end option. build refuses a buffer that cannot hold the widest message with it.
void test_a_long_duid_carries_the_message_past_300_octets(void)
{
    static embed_u8 wide[IDEMIP_DHCP4_DUID_MAX];
    for (embed_word i = 0; i < EMBED_SIZEOF(wide); i++)
    {
        wide[i] = (embed_u8)(i + 1u);
    }
    IdemIpDhcp4Cfg cfg = g_cfg_a;
    cfg.duid = wide;
    cfg.duid_len = (embed_u16)EMBED_SIZEOF(wide);
    bind_ok(work_a, &cfg);
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 1000u, 0u);
    build_ok(work_a);
    const embed_word len = IDEMIP_DHCP4_IO(work_a)->len;
    TEST_ASSERT_TRUE(len > IDEMIP_DHCP4_MSG_BOOTP_MIN);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP4_OPT_END, g_out[len - 1u]);

    embed_u8 n = 0u;
    const embed_u8 *v = opt_find(g_out, len, IDEMIP_DHCP4_OPT_CLIENT_ID, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + EMBED_SIZEOF(wide), n);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP4_CLIENT_ID_TYPE_DUID, v[0]);
    TEST_ASSERT_EQUAL_HEX32(IAID_A, get32(v + IDEMIP_DHCP4_CLIENT_ID_OFF_IAID));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(wide, v + IDEMIP_DHCP4_CLIENT_ID_OFF_DUID, EMBED_SIZEOF(wide));

    // A buffer one octet short of the message can never hold it.
    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = (embed_word)(len - 1u);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP4_IO(work_a)->len);
}
#endif

// RFC 2131 sec 4.1: "A client that cannot receive unicast IP datagrams until its protocol software has been
// configured with an IP address SHOULD set the BROADCAST bit in the 'flags' field to 1 ... A client
// that can receive unicast IP datagrams before its protocol software has been configured SHOULD clear
// the BROADCAST bit to 0." g_cfg_a sets it, g_cfg_b does not.
//
// RFC 1542 sec 3.1.1: "it SHOULD set (to 1) the newly-defined BROADCAST flag in the 'flags' field"
// RFC 1542 sec 3.1.1: "it SHOULD NOT set the BROADCAST flag (i.e., it SHOULD clear the BROADCAST flag to 0)."
void test_the_broadcast_flag_follows_the_configuration(void)
{
    to_selecting(work_a);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_DHCP4_FLAG_BROADCAST, get16(g_out + IDEMIP_DHCP4_MSG_OFF_FLAGS));

    bind_ok(work_b, &g_cfg_b);
    start_at(work_b, 0u, 0u);
    tick_at(work_b, 1000u, 0u);
    build_ok(work_b);
    TEST_ASSERT_EQUAL_HEX16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_FLAGS));
}

// --- sec 4.4.1, SELECTING to REQUESTING --------------------------------------

// sec 3.1: the DHCPREQUEST "MUST include the 'server identifier' option to indicate which server it
// has selected", so an offer that names no server cannot be the one selected.
void test_an_offer_without_a_server_identifier_is_not_selected(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

// sec 4.4.1: the client "extracts the server address from the 'server identifier' option in the
// DHCPOFFER message", and 'yiaddr' carries "an available network address". Figure 5's "Select offer/
// send DHCPREQUEST" moves SELECTING to REQUESTING.
void test_an_offer_records_the_parameters_and_moves_to_requesting(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OFFER, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_HEX32(IP_MASK, IDEMIP_DHCP4_IO(work_a)->subnet_mask);
    TEST_ASSERT_EQUAL_HEX32(IP_ROUTER, IDEMIP_DHCP4_IO(work_a)->router);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->server_id);
    TEST_ASSERT_EQUAL_UINT32(7200u, IDEMIP_DHCP4_IO(work_a)->lease_s);
}

// RFC 2132 sec 3.8 lists the name servers "in order of preference". The client decodes them into the
// operand block, and an offer with no option 42 names no NTP server.
void test_the_dns_option_reports_every_address_in_order(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    const Dhcp4Io *io = IDEMIP_DHCP4_IO(work_a);
    TEST_ASSERT_EQUAL_UINT16(2u, io->dns_count);
    TEST_ASSERT_EQUAL_UINT16(2u, io->dns_total);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS1, io->dns[0]);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS2, io->dns[1]);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, io->ntp_count, "an offer with no option 42 named NTP servers");
    TEST_ASSERT_EQUAL_UINT16(0u, io->ntp_total);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, io->route_total, "an offer with no option 121 gave routes");
}

// RFC 2132 sec 8.3: "This option specifies a list of IP addresses indicating NTP [18] servers
// available to the client. Servers SHOULD be listed in order of preference." A list longer than its
// bound reports the first addresses, which the server prefers, and the total it carried.
void test_a_list_past_its_bound_keeps_the_preferred_addresses(void)
{
    embed_u8 dns[16];
    embed_u8 ntp[12];
    for (embed_u32 i = 0u; i < 4u; i++)
    {
        put32(dns + (4u * i), 0x0A000001u + i);
    }
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        put32(ntp + (4u * i), 0x0A000101u + i);
    }

    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_DNS_SERVER, (embed_u8)EMBED_SIZEOF(dns), dns);
    msg_opt(IDEMIP_DHCP4_OPT_NTP_SERVER, (embed_u8)EMBED_SIZEOF(ntp), ntp);
    msg_end();
    feed(work_a);

    const Dhcp4Io *io = IDEMIP_DHCP4_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP4_DNS_MAX, io->dns_count);
    TEST_ASSERT_EQUAL_UINT16(4u, io->dns_total);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP4_NTP_MAX, io->ntp_count);
    TEST_ASSERT_EQUAL_UINT16(3u, io->ntp_total);
    for (embed_u32 i = 0u; i < IDEMIP_DHCP4_DNS_MAX; i++)
    {
        TEST_ASSERT_EQUAL_HEX32(0x0A000001u + i, io->dns[i]);
    }
    for (embed_u32 i = 0u; i < IDEMIP_DHCP4_NTP_MAX; i++)
    {
        TEST_ASSERT_EQUAL_HEX32(0x0A000101u + i, io->ntp[i]);
    }
}

// --- RFC 3442, the classless static routes ------------------------------------

#define IP_GW2 0x0A0000FEu // 10.0.0.254

// RFC 3442 gives the encoding by example: "10.0.0.0 255.0.0.0 8.10" and "10.198.122.47
// 255.255.255.255 32.10.198.122.47". The client "MUST zero any bits in the subnet number where the
// corresponding bit in the mask is zero", as its example 129.210.177.132/25 shows, and a router of
// 0.0.0.0 is a subnet on the link. With option 121 present, "the DHCP client MUST ignore the Router
// option", and the route of width 0 names the router. RFC 3396 joins the option from its two parts.
//
// RFC 3442: "DHCP clients that support this option MUST NOT install the routes specified in the Static Routes option
// (option code 33) if both a Static Routes option and the Classless Static Routes option are provided." RFC 3442: "if
// the DHCP server returns both a Classless Static Routes option and a Static Routes option, the DHCP client MUST ignore
// the Static Routes option." RFC 3442: "DHCP clients requesting this option, and DHCP servers sending this option, MUST
// implement DHCP option concatenation [5]." RFC 3442: "the DHCP client MUST zero any bits in the subnet number where
// the corresponding bit in the mask is zero."
void test_the_classless_routes_are_decoded_and_the_router_option_ignored(void)
{
    embed_u8 routes[29];
    embed_word at = 0u;
    routes[at++] = 0u; // the default route
    put32(routes + at, IP_ROUTER);
    at += 4u;
    routes[at++] = 8u; // 8.10
    routes[at++] = 10u;
    put32(routes + at, IP_GW2);
    at += 4u;
    routes[at++] = 25u; // 25.129.210.177.132, through no router
    routes[at++] = 129u;
    routes[at++] = 210u;
    routes[at++] = 177u;
    routes[at++] = 132u;
    put32(routes + at, 0u);
    at += 4u;
    routes[at++] = 32u; // 32.10.198.122.47
    put32(routes + at, 0x0AC67A2Fu);
    at += 4u;
    put32(routes + at, IP_GW2);
    at += 4u;
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(routes), at);

    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_ROUTES, 13u, routes);
    msg_opt32(IDEMIP_DHCP4_OPT_ROUTER, 0x0A0A0A0Au);
    static const embed_u8 classful[8] = {10u, 9u, 9u, 9u, 10u, 8u, 8u, 8u};
    msg_opt(33u, EMBED_SIZEOF(classful), classful); // RFC 2132 sec 5.8, the Static Routes option
    msg_opt(IDEMIP_DHCP4_OPT_ROUTES, 16u, routes + 13);
    msg_end();
    feed(work_a);

    const Dhcp4Io *io = IDEMIP_DHCP4_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(IP_ROUTER, io->router, "the Router option was read beside option 121");
    TEST_ASSERT_EQUAL_UINT16(4u, io->route_count);
    TEST_ASSERT_EQUAL_UINT16(4u, io->route_total);
    TEST_ASSERT_EQUAL_HEX32(0u, io->routes[0].dest);
    TEST_ASSERT_EQUAL_HEX32(0u, io->routes[0].netmask);
    TEST_ASSERT_EQUAL_HEX32(IP_ROUTER, io->routes[0].router);
    TEST_ASSERT_EQUAL_HEX32(0x0A000000u, io->routes[1].dest);
    TEST_ASSERT_EQUAL_HEX32(0xFF000000u, io->routes[1].netmask);
    TEST_ASSERT_EQUAL_HEX32(IP_GW2, io->routes[1].router);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0x81D2B180u, io->routes[2].dest, "the host bits were not zeroed");
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFF80u, io->routes[2].netmask);
    TEST_ASSERT_EQUAL_HEX32(0u, io->routes[2].router);
    TEST_ASSERT_EQUAL_HEX32(0x0AC67A2Fu, io->routes[3].dest);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, io->routes[3].netmask);
    TEST_ASSERT_EQUAL_HEX32(IP_GW2, io->routes[3].router);
}

// RFC 3442 has the client "ignore the Router option" whenever option 121 comes with it, so option 121
// with no default route leaves the client with no router.
void test_classless_routes_with_no_default_route_name_no_router(void)
{
    embed_u8 route[6] = {8u, 10u, 0u, 0u, 0u, 0u};
    put32(route + 2, IP_GW2);

    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt32(IDEMIP_DHCP4_OPT_ROUTER, IP_ROUTER);
    msg_opt(IDEMIP_DHCP4_OPT_ROUTES, (embed_u8)EMBED_SIZEOF(route), route);
    msg_end();
    feed(work_a);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->router);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_DHCP4_IO(work_a)->route_count);
}

// RFC 3442 has the client "install the routes specified in the option". A table cut short sends some
// datagrams the wrong way, so a table past IDEMIP_DHCP4_ROUTE_MAX reports no routes and its total.
// The first route of width 0 still names the router.
void test_a_route_table_past_its_bound_reports_no_routes(void)
{
    embed_u8 routes[5u * (IDEMIP_DHCP4_ROUTE_MAX + 1u)];
    for (embed_u32 i = 0u; i <= IDEMIP_DHCP4_ROUTE_MAX; i++)
    {
        routes[5u * i] = 0u;
        put32(routes + (5u * i) + 1u, 0x0A000001u + i);
    }

    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_ROUTES, (embed_u8)EMBED_SIZEOF(routes), routes);
    msg_end();
    feed(work_a);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DHCP4_IO(work_a)->route_count);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP4_ROUTE_MAX + 1u, IDEMIP_DHCP4_IO(work_a)->route_total);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0x0A000001u, IDEMIP_DHCP4_IO(work_a)->router,
                                    "a later default route took the place of the first");
}

// RFC 791 sec 3.1 bounds a datagram at 65,535 octets, so no message is longer than IDEMIP_DHCP4_MSG_MAX.
void test_a_message_past_the_longest_datagram_is_discarded(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);

    Dhcp4.clear(work_a);
    to_selecting(work_a);
    IDEMIP_DHCP4_IO(work_a)->input_args.msg = g_msg;
    IDEMIP_DHCP4_IO(work_a)->input_args.len = IDEMIP_DHCP4_MSG_MAX + 1u;
    IDEMIP_DHCP4_IO(work_a)->input_args.src = IP_SERVER;
    Dhcp4.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// Table 4's SELECTING column: broadcast, server-ip MUST, requested-ip MUST, 'ciaddr' zero. sec 4.4.1:
// "The DHCPREQUEST message contains the same 'xid' as the DHCPOFFER message."
//
// RFC 2131 sec 3.1: "The 'requested IP address' option MUST be set to the value of 'yiaddr' in the DHCPOFFER message
// from the server."
// RFC 2131 sec 3.1: "the DHCPREQUEST message MUST use the same value in the DHCP message header's 'secs' field and be
// sent to the same IP broadcast address as the original DHCPDISCOVER message."
// RFC 4039 sec 3.1: "MUST include the 'server identifier' option to indicate which server it has selected"
// RFC 4039 sec 3.1: "The 'requested IP address' option MUST be set to the value of 'yiaddr' in the DHCPOFFER message
// from the server."
void test_the_request_out_of_selecting_names_the_server_and_the_address(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32(IP_BROADCAST, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(XID_A, get32(g_out + IDEMIP_DHCP4_MSG_OFF_XID));
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));

    embed_u8 n = 0;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, &n);
    TEST_ASSERT_NOT_NULL_MESSAGE(v, "Table 4 makes the server identifier a MUST out of SELECTING");
    TEST_ASSERT_EQUAL_UINT8(4u, n);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, get32(v));

    v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_REQUESTED_IP, &n);
    TEST_ASSERT_NOT_NULL_MESSAGE(v, "sec 3.1 makes the requested address the offer's 'yiaddr'");
    TEST_ASSERT_EQUAL_UINT8(4u, n);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(v));
}

// --- sec 4.4.5, the lease and its two times ----------------------------------

// sec 4.4.5: "T1 defaults to (0.5 * duration_of_lease). T2 defaults to (0.875 * duration_of_lease)."
// A 7200-second lease therefore gives T1 3600 and T2 6300.
void test_an_ack_with_no_t1_or_t2_takes_the_section_445_defaults(void)
{
    to_bound(work_a, 7200u);
    TEST_ASSERT_EQUAL_UINT32(7200u, IDEMIP_DHCP4_IO(work_a)->lease_s);
    TEST_ASSERT_EQUAL_UINT32(3600u, IDEMIP_DHCP4_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(6300u, IDEMIP_DHCP4_IO(work_a)->t2_s);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

// sec 4.4.5: "Times T1 and T2 SHOULD be chosen with some random 'fuzz' around a fixed value". The least word gives
// the least times, 1/32 of the lease under the defaults, and the greatest word nearly the same over them. The times
// that a server gives stay as they are.
void test_the_default_times_have_a_random_part(void)
{
    static const embed_u32 words[4] = {0u, 0xFFFFFFFFu, 0x8000FFFFu, 0xFFFF8000u};
    static const embed_u32 t1_s[4] = {3375u, 3824u, 3824u, 3600u};
    static const embed_u32 t2_s[4] = {6075u, 6524u, 6300u, 6524u};
    for (embed_word i = 0u; i < 4u; i++)
    {
        g_rand = words[i];
        Dhcp4.clear(work_a);
        to_bound(work_a, 7200u);
        TEST_ASSERT_EQUAL_UINT32(t1_s[i], IDEMIP_DHCP4_IO(work_a)->t1_s);
        TEST_ASSERT_EQUAL_UINT32(t2_s[i], IDEMIP_DHCP4_IO(work_a)->t2_s);
        Dhcp4.clear(work_a);
        to_bound(work_a, IDEMIP_DHCP4_TIME_INFINITE - 1u);
        TEST_ASSERT_LESS_THAN_UINT32(IDEMIP_DHCP4_IO(work_a)->t2_s, IDEMIP_DHCP4_IO(work_a)->t1_s);
        TEST_ASSERT_LESS_THAN_UINT32(IDEMIP_DHCP4_TIME_INFINITE - 1u, IDEMIP_DHCP4_IO(work_a)->t2_s);
    }
}

// RFC 2132 sec 9.11 and sec 9.12 let the server name T1 and T2, and RFC 2131 sec 4.4.5 requires "T1 MUST be
// earlier than T2, which, in turn, MUST be earlier than the time at which the client's lease will
// expire", so a pair that satisfies it is taken.
void test_an_ordered_t1_and_t2_from_the_server_are_taken(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    build_ok(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_T1, 1800u);
    msg_opt32(IDEMIP_DHCP4_OPT_T2, 3000u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(1800u, IDEMIP_DHCP4_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(3000u, IDEMIP_DHCP4_IO(work_a)->t2_s);
}

// The same MUST refuses the pair the other way around: T1 at 5000 is not earlier than T2 at 1000, so
// the sec 4.4.5 defaults stand instead.
void test_a_t1_after_t2_falls_back_to_the_section_445_defaults(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    build_ok(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_T1, 5000u);
    msg_opt32(IDEMIP_DHCP4_OPT_T2, 1000u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(3600u, IDEMIP_DHCP4_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(6300u, IDEMIP_DHCP4_IO(work_a)->t2_s);
}

// A T2 at or past the lease fails the same MUST, the lease having to expire last.
void test_a_t2_past_the_lease_falls_back_to_the_section_445_defaults(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    build_ok(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_T1, 1800u);
    msg_opt32(IDEMIP_DHCP4_OPT_T2, 9000u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_UINT32(3600u, IDEMIP_DHCP4_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(6300u, IDEMIP_DHCP4_IO(work_a)->t2_s);
}

// sec 4.4.5: "At time T1 the client moves to RENEWING state and sends (via unicast) a DHCPREQUEST
// message to the server to extend its lease. The client sets the 'ciaddr' field in the DHCPREQUEST to
// its current network address. ... The client MUST NOT include a 'server identifier'." Table 4 also
// makes the requested address a MUST NOT there. The DHCPREQUEST went out at 1000 ms, so T1 of 3600
// seconds falls at 3601000 ms.
static void nak_in(void)
{
    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_NAK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
}

// RFC 2131 sec 3.1: "If the client receives a DHCPNAK message, the client restarts the configuration process."
// Sec 4.4.5 has the client that lost its lease request "network initialization parameters as if the client were
// uninitialized". Neither has a wait, so the deadline of a message that no longer goes out holds nothing back.
void test_a_client_that_lost_its_lease_starts_again_at_once(void)
{
    const Dhcp4Io *const io = IDEMIP_DHCP4_IO(work_a);
    for (unsigned way = 0u; way < 4u; way++)
    {
        Dhcp4.clear(work_a);
        to_bound(work_a, 1000u);
        embed_u32 now = 501000u; // T1 of the lease
        if (way == 0u)
        {
            Dhcp4.stop(work_a);
            to_selecting(work_a);
            offer_in(work_a, 1000u);
            build_ok(work_a); // a DHCPREQUEST, which has its retransmission in four seconds
            now = 1000u;
            nak_in();
        }
        else
        {
            tick_at(work_a, now, 0u);
            TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, io->state);
            build_ok(work_a);
        }
        if (way == 1u)
        {
            nak_in();
        }
        if (way >= 2u)
        {
            now = 876000u; // T2
            tick_at(work_a, now, 0u);
            TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBINDING, io->state);
            build_ok(work_a);
        }
        if (way == 2u)
        {
            nak_in();
        }
        if (way == 3u)
        {
            now = 1001000u; // the end of the lease
            tick_at(work_a, now, 0u);
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, io->state);
        start_at(work_a, now, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "an old deadline holds the start back");
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, io->state);
    }
}

// The wait at @p now, after a check that the tick has nothing before its end, and a step at it.
static embed_u32 wait_out(embed_u32 now)
{
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(work_a);
    io->tick_args.now_ms = now;
    Dhcp4.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    const embed_u32 until = io->until_ms;
    TEST_ASSERT_NOT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until);
    if (until != 0u)
    {
        tick_at(work_a, now + until - 1u, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "a step was due before the end of the wait");
    }
    tick_at(work_a, now + until, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "no step is due at the end of the wait");
    return now + until;
}

static embed_u32 wait_in(embed_u32 now)
{
    IDEMIP_DHCP4_IO(work_a)->tick_args.now_ms = now;
    Dhcp4.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    return IDEMIP_DHCP4_IO(work_a)->until_ms;
}

// The wait covers each deadline of RFC 2131: the start and the retransmissions (sec 4.4.1, sec 4.1), T1, T2 and the end
// of the lease (sec 4.4.5). A message that waits for a build is due at once.
void test_the_wait_ends_at_each_deadline(void)
{
    Dhcp4.wait(EMBED_NULL);
    Dhcp4.clear(work_a);
    Dhcp4.wait(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "no bind ran");
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, IDEMIP_DHCP4_IO(work_a)->until_ms);
    bind_ok(work_a, &g_cfg_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_in(1000u));
    start_at(work_a, 1000u, 0u);
    embed_u32 now = wait_out(1000u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, wait_in(now), "a message waits for its build");
    build_ok(work_a);
    now = wait_out(now);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, IDEMIP_DHCP4_IO(work_a)->msg_type);
    offer_in(work_a, 1000u);
    TEST_ASSERT_EQUAL_UINT32(0u, wait_in(now));
    build_ok(work_a);
    (void)wait_out(now);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);

    // The lease of 1000 seconds has T1 at 500, T2 at 875 and its end at 1000.
    Dhcp4.stop(work_a);
    to_bound(work_a, 1000u);
    now = IDEMIP_DHCP4_IO(work_a)->tick_args.now_ms;
    unsigned steps = 0u;
    embed_bool rebound = EMBED_FALSE;
    for (IdemIpDhcp4State last = IDEMIP_DHCP4_BOUND; last != IDEMIP_DHCP4_INIT; last = IDEMIP_DHCP4_IO(work_a)->state)
    {
        TEST_ASSERT_LESS_THAN_UINT(20u, steps);
        now = wait_out(now);
        if (IDEMIP_DHCP4_IO(work_a)->state != IDEMIP_DHCP4_INIT)
        {
            build_ok(work_a);
        }
        if (steps == 0u)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
        }
        rebound = (embed_bool)(rebound || IDEMIP_DHCP4_IO(work_a)->state == IDEMIP_DHCP4_REBINDING);
        steps++;
    }
    TEST_ASSERT_TRUE(rebound);
    TEST_ASSERT_GREATER_THAN_UINT_MESSAGE(3u, steps, "each state sends its message again");
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_in(now));

    // RFC 2131 sec 3.3: an infinite lease has no deadline.
    to_bound(work_a, IDEMIP_DHCP4_TIME_INFINITE);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_in(IDEMIP_DHCP4_IO(work_a)->tick_args.now_ms));
}

// RFC 2131 sec 3.1: after a DHCPDECLINE, the start waits "a minimum of ten seconds". The wait has that time, and no
// tick starts the client. A DHCPINFORM has the deadline of its retransmission.
void test_the_wait_in_init(void)
{
    Dhcp4Io *const io = IDEMIP_DHCP4_IO(work_a);
    to_bound(work_a, 1000u);
    const embed_u32 now = io->tick_args.now_ms;
    Dhcp4.decline(work_a);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, io->state);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP4_DECLINE_WAIT_MS, wait_in(now));
    TEST_ASSERT_EQUAL_UINT32(1u, wait_in(now + IDEMIP_DHCP4_DECLINE_WAIT_MS - 1u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_in(now + IDEMIP_DHCP4_DECLINE_WAIT_MS));
    io->offered_ip = IP_OFFER;
    io->start_args = (Dhcp4StartArgs){.xid = XID_A, .now_ms = now + IDEMIP_DHCP4_DECLINE_WAIT_MS};
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT32(0u, wait_in(now + IDEMIP_DHCP4_DECLINE_WAIT_MS));
    build_ok(work_a);
    (void)wait_out(now + IDEMIP_DHCP4_DECLINE_WAIT_MS);
}

void test_t1_moves_bound_to_renewing_and_unicasts_to_the_leasing_server(void)
{
    to_bound(work_a, 7200u);
    tick_at(work_a, 3600999u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);

    tick_at(work_a, 3601000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);

    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, EMBED_NULL),
                             "sec 4.4.5 forbids a server identifier in a renewing DHCPREQUEST");
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_REQUESTED_IP, EMBED_NULL),
                             "Table 4 forbids a requested address in a renewing DHCPREQUEST");
    // sec 4.1's BROADCAST bit is for a client without an address, and this one has 'ciaddr'.
    TEST_ASSERT_EQUAL_HEX16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_FLAGS));
}

// sec 4.4.5: "If no DHCPACK arrives before time T2, the client moves to REBINDING state and sends (via
// broadcast) a DHCPREQUEST message to extend its lease." T2 of 6300 seconds falls at 6301000 ms.
void test_t2_moves_to_rebinding_and_broadcasts(void)
{
    to_bound(work_a, 7200u);
    tick_at(work_a, 6301000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBINDING, IDEMIP_DHCP4_IO(work_a)->state);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_HEX32(IP_BROADCAST, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, EMBED_NULL));
}

// sec 4.4.5: "When the client receives a DHCPACK from the server ... The client has successfully
// reacquired its network address, returns to BOUND state."
void test_an_ack_in_renewing_returns_the_machine_to_bound(void)
{
    to_bound(work_a, 7200u);
    tick_at(work_a, 3601000u, 0u);
    build_ok(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    // The lease is measured from the renewal, so T1 is 3600 seconds past 3601000 ms.
    tick_at(work_a, 7200999u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
    tick_at(work_a, 7201000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
}

// sec 4.4.5: "If the lease expires before the client receives a DHCPACK, the client moves to INIT
// state, MUST immediately stop any other network processing." The lease of 7200 seconds ends at
// 7201000 ms, measured from the DHCPREQUEST at 1000.
void test_the_lease_expiry_returns_the_machine_to_init_with_no_address(void)
{
    to_bound(work_a, 7200u);
    tick_at(work_a, 7201000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->lease_s);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->server_id);
}

// sec 3.3: "The time value of 0xffffffff is reserved to represent 'infinity'", so no deadline runs
// over such a lease.
void test_an_infinite_lease_runs_no_deadline(void)
{
    to_bound(work_a, IDEMIP_DHCP4_TIME_INFINITE);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP4_TIME_INFINITE, IDEMIP_DHCP4_IO(work_a)->lease_s);
    tick_at(work_a, 0xF0000000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

static embed_u16 sends_secs(embed_u32 now_ms)
{
    tick_at(work_a, now_ms, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status, "no message is due");
    build_ok(work_a);
    return get16(g_out + IDEMIP_DHCP4_MSG_OFF_SECS);
}

// The first message has 0, and each later DHCPDISCOVER has the seconds since then, up to the 65535 that the field
// holds. The DHCPREQUEST has the value of the DHCPDISCOVER, and each try of it does too. A renewal counts from its own
// first message, and a rebinding goes on with that count.
//
// RFC 1542 sec 3.2: "SHOULD represent the elapsed time, in seconds, since the client sent its first BOOTREQUEST
// message."
// RFC 1542 sec 3.2: "the 'secs' field of the first BOOTREQUEST message SHOULD be set to zero."
// RFC 1542 sec 3.2: "Clients SHOULD NOT set the 'secs' field to a value which is constant for all BOOTREQUEST
// messages."
// RFC 4039 sec 3.1: "the DHCPREQUEST message MUST use the same value in the DHCP message header's 'secs' field"
void test_the_secs_field_counts_from_the_first_message(void)
{
    to_selecting(work_a);
    TEST_ASSERT_EQUAL_UINT16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_SECS));
    TEST_ASSERT_EQUAL_UINT16(9u, sends_secs(10999u));
    TEST_ASSERT_EQUAL_UINT16(30u, sends_secs(31000u));
    offer_in(work_a, 7200u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_UINT16(30u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_SECS));
    TEST_ASSERT_EQUAL_UINT16(30u, sends_secs(41000u));
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT16(0u, sends_secs(3641000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT16(1400u, sends_secs(5041000u));
    TEST_ASSERT_EQUAL_UINT16(2700u, sends_secs(6341000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBINDING, IDEMIP_DHCP4_IO(work_a)->state);
}

void test_the_secs_field_stops_at_its_last_value(void)
{
    to_selecting(work_a);
    TEST_ASSERT_EQUAL_UINT16(65535u, sends_secs(65536000u));
    TEST_ASSERT_EQUAL_UINT16(65535u, sends_secs(70000000u));
    TEST_ASSERT_EQUAL_UINT16(65535u, sends_secs(200000000u));
}

// A client passes over the MBZ bits and the 'giaddr' field of a reply. The address of a relay agent is not that of a
// router.
//
// RFC 1542 sec 2.2: "They MUST be set to zero by clients and ignored by servers and relay agents."
// RFC 1542 sec 2.2: "MBZ MUST BE ZERO (reserved for future use)"
// RFC 1542 sec 3.1.2: "A client MUST set these bits to zero in all BOOTREQUEST messages it generates."
// RFC 1542 sec 3.1.2: "A client MUST ignore these bits in all BOOTREPLY messages it receives."
// RFC 1542 sec 3.3: "The client SHOULD adopt the IP address specified in 'yiaddr' and begin using it as soon as
// possible."
// RFC 1542 sec 3.4: "MUST NOT interpret the 'giaddr' field of a BOOTREPLY message to be the IP address of an IP
// router."
// RFC 1542 sec 3.4: "SHOULD completely ignore the contents of the 'giaddr' field in BOOTREPLY messages."
void test_a_reply_through_a_relay_agent_gives_no_router(void)
{
    to_selecting(work_a);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        msg_begin(XID_A, IP_OFFER, (embed_u8)((i == 0u) ? IDEMIP_DHCP4_OFFER : IDEMIP_DHCP4_ACK), g_mac_a);
        g_msg[IDEMIP_DHCP4_MSG_OFF_FLAGS] = 0xFFu;
        g_msg[IDEMIP_DHCP4_MSG_OFF_FLAGS + 1u] = 0xFFu;
        put32(g_msg + IDEMIP_DHCP4_MSG_OFF_GIADDR, IP_ROUTER);
        msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
        msg_end();
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
        TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->router);
        if (i == 0u)
        {
            build_ok(work_a);
            TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_GIADDR));
            TEST_ASSERT_EQUAL_HEX16(IDEMIP_DHCP4_FLAG_BROADCAST, get16(g_out + IDEMIP_DHCP4_MSG_OFF_FLAGS));
        }
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

// sec 4.4.5: in RENEWING the client "SHOULD wait one-half of the remaining time until T2 ... down to a
// minimum of 60 seconds, before retransmitting the DHCPREQUEST message". At T1 of 3601000 ms with T2
// at 6301000 the half is 1350000 ms, which is above the floor, so the retransmission waits it out.
void test_a_renewing_retransmission_waits_half_the_time_left_to_t2(void)
{
    to_bound(work_a, 7200u);
    tick_at(work_a, 3601000u, 0u); // T1
    build_ok(work_a);
    // The jitter is drawn over [-1, +1] seconds, so the earliest the deadline can fall is one second
    // below half the span and the latest one second above it.
    tick_at(work_a, 3601000u + 1350000u - 1001u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                  "a renewing retransmission fired before half the time to T2");
    tick_at(work_a, 3601000u + 1350000u + 1001u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
}

// --- sec 4.1, the retransmission backoff -------------------------------------

// sec 4.1: "the delay before the first retransmission SHOULD be 4 seconds randomized by the value of
// a uniform random number chosen from the range -1 to +1 ... The delay before the next retransmission
// SHOULD be 8 seconds ... The retransmission delay SHOULD be doubled with subsequent retransmissions
// up to a maximum of 64 seconds." A random word of 0 draws the low end of each span.
//
// RFC 2131 sec 4.1: "The client MUST adopt a retransmission strategy that incorporates a randomized exponential backoff
// algorithm to determine the delay between retransmissions."
// RFC 2131 sec 4.1: "The delay between retransmissions SHOULD be chosen to allow sufficient time for replies from the
// server to be delivered"
void test_the_discover_backoff_doubles_from_four_seconds_to_sixty_four(void)
{
    to_selecting(work_a);
    embed_u32 now = 1000u;
    embed_u32 expect[6] = {4000u, 8000u, 16000u, 32000u, 64000u, 64000u};
    for (unsigned k = 0; k < 6u; k++)
    {
        embed_u32 low = expect[k] - IDEMIP_DHCP4_JITTER_MS;
        tick_at(work_a, now + low - 1u, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                      "a retransmission fired before its sec 4.1 delay");
        tick_at(work_a, now + low, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status,
                                      "a retransmission did not fire at its sec 4.1 delay");
        now += low;
        build_ok(work_a);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, IDEMIP_DHCP4_IO(work_a)->msg_type);
    }
}

// The same delay drawn from the top of the range: the jitter never puts the deadline more than one
// second past the doubled value. The first DHCPDISCOVER went out at 1000 ms with the low word, so its
// retransmission falls at 4000 and the one after it doubles 4 seconds to 8.
//
// RFC 2131 sec 4.1: "The client MUST adopt a retransmission strategy that incorporates a randomized exponential backoff
// algorithm to determine the delay between retransmissions."
void test_the_backoff_jitter_stays_inside_one_second(void)
{
    to_selecting(work_a);
    tick_at(work_a, 4000u, IDEMIP_DHCP4_JITTER_MS << 1u); // draws the high end of [-1, +1] seconds
    build_ok(work_a);
    embed_u32 high = 4000u + (IDEMIP_DHCP4_RETRY_BASE_MS << 1u) + IDEMIP_DHCP4_JITTER_MS;
    tick_at(work_a, high - 1u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                  "the sec 4.1 jitter fired the retransmission early");
    tick_at(work_a, high, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status,
                                  "the sec 4.1 jitter put the retransmission past one second");
}

// sec 3.1: a client "might retransmit the DHCPREQUEST message four times ... before restarting the
// initialization procedure. If the client receives neither a DHCPACK or a DHCPNAK message after
// employing the retransmission algorithm, the client reverts to INIT state."
void test_a_request_that_is_never_answered_reverts_to_init(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    embed_u32 now = 1000u;
    for (unsigned k = 0; k < IDEMIP_DHCP4_REQUEST_TRIES; k++)
    {
        build_ok(work_a);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
        now += 70000u; // past any sec 4.1 delay, the longest being 64 seconds plus a second of jitter
        tick_at(work_a, now, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

// --- sec 4.4, what each state discards ---------------------------------------

// sec 4.4.1: "If the 'xid' of an arriving DHCPOFFER message does not match the 'xid' of the most
// recent DHCPDISCOVER message, the DHCPOFFER message must be silently discarded."
void test_a_message_with_a_foreign_xid_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A ^ 0xFFFFFFFFu, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 2132 sec 2: the cookie "identifies the mode in which the succeeding data is to be interpreted",
// so options behind anything else are not DHCP options at all.
void test_a_message_with_the_wrong_cookie_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_COOKIE, 0x63825364u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 2131 sec 4.2: with no 'client identifier' option "the server MUST use the contents of the
// 'chaddr' field to identify the client", so a reply carrying another client's is not this one's.
void test_a_message_with_a_foreign_chaddr_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_b);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 1542 sec 2.1: "The 'op' (opcode) field of the message must contain either the code for a
// BOOTREQUEST (1) or the code for a BOOTREPLY (2)", and a client's own op is not a reply.
void test_a_message_that_is_not_a_bootreply_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    g_msg[IDEMIP_DHCP4_MSG_OFF_OP] = IDEMIP_DHCP4_OP_BOOTREQUEST;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// sec 4.4.1: in SELECTING "Any arriving DHCPACK messages must be silently discarded."
void test_an_ack_in_selecting_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

// Figure 5: BOUND answers "DHCPOFFER, DHCPACK, DHCPNAK/Discard", so a lease already held is not
// disturbed by any of the three.
void test_bound_discards_an_offer_an_ack_and_a_nak(void)
{
    to_bound(work_a, 7200u);
    msg_begin(XID_A, 0x0A000001u, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);

    msg_begin(XID_A, 0x0A000001u, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 60u);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);

    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_NAK, g_mac_a);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT32(7200u, IDEMIP_DHCP4_IO(work_a)->lease_s);
}

// Figure 5: REQUESTING answers "DHCPNAK/Restart", and sec 3.1 point 5 says "If the client receives a
// DHCPNAK message, the client restarts the configuration process", which is INIT with no address.
void test_a_nak_in_requesting_returns_the_machine_to_init(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    build_ok(work_a);
    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_NAK, g_mac_a);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_NAK, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->server_id);
}

// RFC 2131 sec 3.2: "If a server receives a DHCPREQUEST message with an invalid 'requested IP address', the server
// SHOULD respond to the client with a DHCPNAK message." The client then has no address, and the next start asks for a
// new one.
void test_a_nak_in_rebooting_gives_the_known_address_up(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 0u, 0u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBOOTING, IDEMIP_DHCP4_IO(work_a)->state);
    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_NAK, g_mac_a);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    start_at(work_a, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// Figure 5: RENEWING answers "DHCPNAK/Halt network", which gives the address up.
void test_a_nak_in_renewing_halts_the_network(void)
{
    to_bound(work_a, 7200u);
    tick_at(work_a, 3601000u, 0u);
    build_ok(work_a);
    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_NAK, g_mac_a);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

// sec 4.4: "A client can receive the following messages from a server: DHCPOFFER, DHCPACK, DHCPNAK."
// A client's own message type is not one of them.
void test_a_client_message_type_from_a_server_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_DISCOVER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// --- RFC 2132, the option walk ----------------------------------------------

// RFC 2132 sec 2: "The length octet is followed by 'length' octets of data", so an option whose data
// runs past the message is not one and the message is discarded.
//
// RFC 2131 sec 4.1: "Any individual option in the 'options', 'sname' and 'file' fields MUST be entirely contained in
// that field."
void test_an_option_running_past_the_message_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    g_msg_len = (embed_word)(g_msg_at - 1u); // the last option's data is one octet short
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 2132 sec 3.3: the subnet mask option's "length is 4 octets". A different length is not that
// option.
void test_an_option_with_the_wrong_length_is_discarded(void)
{
    to_selecting(work_a);
    embed_u8 three[3] = {0xFFu, 0xFFu, 0xFFu};
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_SUBNET_MASK, 3u, three);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->subnet_mask);
}

// The first router of the option is the one that the client takes, and the servers keep their order.
//
// RFC 2132 sec 3.5: "Routers SHOULD be listed in order of preference."
// RFC 2132 sec 3.5: "The minimum length for the router option is 4 octets, and the length MUST always be a multiple of
// 4."
// RFC 2132 sec 3.8: "Servers SHOULD be listed in order of preference."
// RFC 2132 sec 3.8: "The minimum length for this option is 4 octets, and the length MUST always be a multiple of 4."
// RFC 2132 sec 8.3: "Servers SHOULD be listed in order of preference."
// RFC 2132 sec 8.3: "Its minimum length is 4, and the length MUST be a multiple of 4."
void test_each_list_of_addresses_has_its_length_and_its_order(void)
{
    static const embed_u8 codes[3] = {IDEMIP_DHCP4_OPT_ROUTER, IDEMIP_DHCP4_OPT_DNS_SERVER,
                                      IDEMIP_DHCP4_OPT_NTP_SERVER};
    static const embed_u8 lens[4] = {0u, 3u, 6u, 8u};
    static const embed_u8 two[8] = {10u, 0u, 0u, 9u, 10u, 0u, 0u, 3u};
    for (embed_u32 i = 0u; i < 12u; i++)
    {
        const embed_u8 code = codes[i >> 2];
        const embed_u8 len = lens[i & 3u];
        setUp();
        to_selecting(work_a);
        msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
        msg_opt(code, len, two);
        msg_end();
        feed(work_a);
        const Dhcp4Io *const io = IDEMIP_DHCP4_IO(work_a);
        TEST_ASSERT_EQUAL_INT((len == 8u) ? IDEMIP_OK : IDEMIP_ERR, io->status);
        if (len != 8u)
        {
            continue;
        }
        const embed_u32 first = (code == IDEMIP_DHCP4_OPT_ROUTER)       ? io->router
                                : (code == IDEMIP_DHCP4_OPT_DNS_SERVER) ? io->dns[0]
                                                                        : io->ntp[0];
        TEST_ASSERT_EQUAL_HEX32(0x0A000009u, first);
    }
}

// RFC 2132 sec 3.5: the router option's "length MUST always be a multiple of 4".
void test_a_router_option_that_is_not_a_multiple_of_four_is_discarded(void)
{
    to_selecting(work_a);
    embed_u8 six[6] = {1u, 2u, 3u, 4u, 5u, 6u};
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_ROUTER, 6u, six);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// RFC 3396 sec 4: "when it receives two options of the same type, it should concatenate them." Two
// whole subnet masks join into 8 octets, which RFC 2132 sec 3.3's "length is 4 octets" does not allow. A mask
// split into two parts joins into one whole mask.
void test_a_repeated_option_is_joined_into_one(void)
{
    static const embed_u8 front[2] = {0xFFu, 0xFFu};
    static const embed_u8 back[2] = {0xF0u, 0x00u};

    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, 0xFF000000u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);

    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_SUBNET_MASK, 2u, front);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_SUBNET_MASK, 2u, back);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFF000u, IDEMIP_DHCP4_IO(work_a)->subnet_mask);
}

// RFC 2132 sec 9.3: option 52 value 3 means "both fields are used to hold options", and RFC 2131
// sec 4.1 reads 'options' first, then 'file', then 'sname'. The mask goes in 'file' and the server
// identifier in 'sname', so a message is only accepted when both regions are walked.
void test_options_overloaded_into_file_and_sname_are_read(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    embed_u8 both = 3u;
    msg_opt(IDEMIP_DHCP4_OPT_OVERLOAD, 1u, &both);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
    msg_end();

    embed_word at = IDEMIP_DHCP4_MSG_OFF_FILE;
    g_msg[at++] = IDEMIP_DHCP4_OPT_SUBNET_MASK;
    g_msg[at++] = 4u;
    put32(g_msg + at, IP_MASK);
    at += 4u;
    g_msg[at] = IDEMIP_DHCP4_OPT_END;

    at = IDEMIP_DHCP4_MSG_OFF_SNAME;
    g_msg[at++] = IDEMIP_DHCP4_OPT_SERVER_ID;
    g_msg[at++] = 4u;
    put32(g_msg + at, IP_SERVER);
    at += 4u;
    g_msg[at] = IDEMIP_DHCP4_OPT_END;

    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(IP_MASK, IDEMIP_DHCP4_IO(work_a)->subnet_mask);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->server_id);
    TEST_ASSERT_EQUAL_UINT32(600u, IDEMIP_DHCP4_IO(work_a)->lease_s);
}

// The list has 12 octets: 5 in 'options', 5 in 'file' and 2 in 'sname'. The aggregate buffer has the fields in that
// order, which is not their order in the message.
//
// RFC 3396 sec 5: "the buffers MUST appear in the locations in the DHCP packet described in RFC 2131 [3]."
void test_a_list_split_over_the_three_fields_is_joined_in_their_order(void)
{
    embed_u8 dns[12];
    put32(dns, IP_DNS1);
    put32(dns + 4, IP_DNS2);
    put32(dns + 8, IP_ROUTER);
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    const embed_u8 both = 3u;
    msg_opt(IDEMIP_DHCP4_OPT_OVERLOAD, 1u, &both);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_DNS_SERVER, 5u, dns);
    msg_end();
    static const embed_word field[2] = {IDEMIP_DHCP4_MSG_OFF_FILE, IDEMIP_DHCP4_MSG_OFF_SNAME};
    static const embed_u8 part[2][2] = {{5u, 5u}, {10u, 2u}}; // the first octet of the part, and its length
    for (embed_word i = 0u; i < 2u; i++)
    {
        embed_u8 *const at = g_msg + field[i];
        at[0] = IDEMIP_DHCP4_OPT_DNS_SERVER;
        at[1] = part[i][1];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = at + 2, .at = dns + part[i][0], .size = part[i][1]);
        at[2u + part[i][1]] = IDEMIP_DHCP4_OPT_END;
    }
    feed(work_a);
    const Dhcp4Io *const io = IDEMIP_DHCP4_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(3u, io->dns_count);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS1, io->dns[0]);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS2, io->dns[1]);
}

// With no overload option, the two fields have the names of BOOTP, and an octet there that looks like an option is
// none.
//
// RFC 3396 sec 5: "If the encoding agent does not choose to use either or both of these two fields, then they MUST NOT
// be considered part of the aggregate option buffer in that case."
void test_a_field_that_no_overload_names_has_no_option(void)
{
    embed_u8 dns[4];
    put32(dns, IP_DNS1);
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_DNS_SERVER, 4u, dns);
    msg_end();
    static const embed_word field[2] = {IDEMIP_DHCP4_MSG_OFF_FILE, IDEMIP_DHCP4_MSG_OFF_SNAME};
    for (embed_word i = 0u; i < 2u; i++)
    {
        g_msg[field[i]] = IDEMIP_DHCP4_OPT_DNS_SERVER;
        g_msg[field[i] + 1u] = 4u;
        put32(g_msg + field[i] + 2u, IP_DNS2);
    }
    feed(work_a);
    const Dhcp4Io *const io = IDEMIP_DHCP4_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(1u, io->dns_count);
    TEST_ASSERT_EQUAL_HEX32(IP_DNS1, io->dns[0]);
}

// RFC 2132 sec 9.3: "Legal values for this option are:" 1, 2 and 3, so anything else is not that
// option.
void test_an_illegal_overload_value_is_discarded(void)
{
    to_selecting(work_a);
    embed_u8 bad = 4u;
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_OVERLOAD, 1u, &bad);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// RFC 2131 sec 4.1: the type is an option, so a message carrying none says nothing a client can act
// on.
void test_a_message_with_no_message_type_option_is_discarded(void)
{
    to_selecting(work_a);
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    g_msg[IDEMIP_DHCP4_MSG_OFF_OP] = IDEMIP_DHCP4_OP_BOOTREPLY;
    g_msg[IDEMIP_DHCP4_MSG_OFF_HTYPE] = 1u;
    g_msg[IDEMIP_DHCP4_MSG_OFF_HLEN] = 6u;
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_XID, XID_A);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_msg + IDEMIP_DHCP4_MSG_OFF_CHADDR, .at = g_mac_a, .size = 6);
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_COOKIE, IDEMIP_DHCP4_MAGIC_COOKIE);
    g_msg[IDEMIP_DHCP4_MSG_OFF_OPTIONS] = IDEMIP_DHCP4_OPT_END;
    g_msg_len = IDEMIP_DHCP4_MSG_BOOTP_MIN;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DHCP4_IO(work_a)->msg_type);
}

// RFC 2131 sec 2, Table 1 puts 240 octets ahead of the first option, so a shorter datagram is not a
// DHCP message.
void test_a_message_shorter_than_the_fixed_part_is_discarded(void)
{
    to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    g_msg_len = IDEMIP_DHCP4_FIXED_LEN - 1u;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// --- sec 4.4.2, INIT-REBOOT --------------------------------------------------

// sec 4.4.2: "The client begins in INIT-REBOOT state and sends a DHCPREQUEST message. The client MUST
// insert its known network address as a 'requested IP address' option ... The client MUST NOT include
// a 'server identifier' in the DHCPREQUEST message. The client then broadcasts the DHCPREQUEST."
//
// RFC 2131 sec 3.2: "As the client has not received its network address, it MUST NOT fill in the 'ciaddr' field."
// RFC 2131 sec 4.4.2: "The client MUST insert its known network address as a 'requested IP address' option in the
// DHCPREQUEST message."
void test_a_known_address_reboots_with_a_broadcast_request(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    start_at(work_a, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT_REBOOT, IDEMIP_DHCP4_IO(work_a)->state);

    tick_at(work_a, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBOOTING, IDEMIP_DHCP4_IO(work_a)->state);

    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32(IP_BROADCAST, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR)); // Table 4, "zero"
    embed_u8 n = 0;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_REQUESTED_IP, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(v));
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, EMBED_NULL),
                             "sec 4.4.2 forbids a server identifier out of INIT-REBOOT");
}

// sec 4.4.2: "Once a DHCPACK message with an 'xid' field matching that in the client's DHCPREQUEST
// message arrives from any server, the client is initialized and moves to BOUND state." An ACK from a
// server this machine never heard an offer from is one such.
void test_a_rebooting_ack_from_any_server_binds_the_lease(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 0u, 0u);
    build_ok(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 1200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(1200u, IDEMIP_DHCP4_IO(work_a)->lease_s);
    TEST_ASSERT_EQUAL_UINT32(600u, IDEMIP_DHCP4_IO(work_a)->t1_s);  // sec 4.4.5, 0.5 of the lease
    TEST_ASSERT_EQUAL_UINT32(1050u, IDEMIP_DHCP4_IO(work_a)->t2_s); // sec 4.4.5, 0.875 of the lease
}

// --- sec 4.4.6 and sec 4.4.1, giving an address up ---------------------------

// sec 4.4.6 with Table 5: a DHCPRELEASE carries 'ciaddr' and the server identifier, no requested
// address, 'secs' 0 and no flags, and sec 4.4.4 says "The client unicasts DHCPRELEASE messages to the
// server."
void test_a_release_unicasts_to_the_server_and_ends_the_lease(void)
{
    to_bound(work_a, 7200u);
    Dhcp4.release(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_RELEASE, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));
    TEST_ASSERT_EQUAL_HEX16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_SECS));
    TEST_ASSERT_EQUAL_HEX16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_FLAGS));
    embed_u8 n = 0;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, get32(v));
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_REQUESTED_IP, EMBED_NULL),
                             "Table 5 forbids a requested address in a DHCPRELEASE");
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_LEASE_TIME, EMBED_NULL),
                             "Table 5 forbids a lease time in a DHCPRELEASE");

    // The address is given up, and nothing is retransmitted.
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}

// sec 4.4.6 releases "its assigned network address", so a machine holding none has nothing to release.
void test_a_release_without_a_lease_is_refused(void)
{
    to_selecting(work_a);
    Dhcp4.release(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// sec 3.1 point 5 with Table 5: a DHCPDECLINE carries the requested address and the server
// identifier, 'ciaddr' zero and 'secs' 0, and sec 4.4.4 broadcasts it.
void test_a_decline_names_the_address_already_in_use(void)
{
    to_bound(work_a, 7200u);
    Dhcp4.decline(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DECLINE, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32(IP_BROADCAST, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));
    TEST_ASSERT_EQUAL_HEX16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_SECS));
    embed_u8 n = 0;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_REQUESTED_IP, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(v));
    v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, get32(v));
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MAX_MSG_SIZE, EMBED_NULL),
                             "sec 9.10 says the message size option should not appear in a DHCPDECLINE");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
}

// Table 5 has the 'message' option as "SHOULD" in a DHCPDECLINE and a DHCPRELEASE alone. RFC 2132 sec 9.9: a client
// uses it "to indicate the why the client declined the offered parameters."
//
// RFC 2131 sec 4.4.1: "Message SHOULD NOT SHOULD NOT SHOULD"
void test_a_decline_and_a_release_say_why(void)
{
    static const char used[] = "already in use";
    static const char over[] = "relinquishing";
    embed_u8 n = 0u;
    to_selecting(work_a);
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MESSAGE, EMBED_NULL));
    Dhcp4.clear(work_a);
    to_bound(work_a, 7200u);
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MESSAGE, EMBED_NULL));
    Dhcp4.decline(work_a);
    build_ok(work_a);
    const embed_u8 *found = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MESSAGE, &n);
    TEST_ASSERT_NOT_NULL(found);
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(used) - 1u, n);
    TEST_ASSERT_EQUAL_MEMORY(used, found, EMBED_SIZEOF(used) - 1u);
    Dhcp4.clear(work_a);
    to_bound(work_a, 7200u);
    Dhcp4.release(work_a);
    build_ok(work_a);
    found = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MESSAGE, &n);
    TEST_ASSERT_NOT_NULL(found);
    TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(over) - 1u, n);
    TEST_ASSERT_EQUAL_MEMORY(over, found, EMBED_SIZEOF(over) - 1u);
}

// sec 3.1 point 5: the client "SHOULD wait a minimum of ten seconds before restarting the
// configuration process to avoid excessive network traffic in case of looping". A restart before then
// is BUSY, since a later call makes progress.
//
// RFC 4039 sec 3.1: "The client SHOULD wait a minimum of ten seconds before restarting the configuration process"
void test_a_restart_after_a_decline_waits_ten_seconds(void)
{
    to_bound(work_a, 7200u);
    Dhcp4.decline(work_a);
    build_ok(work_a);
    // The decline went out on the clock the last tick supplied, which to_bound left at 1000 ms.
    start_at(work_a, 1000u + IDEMIP_DHCP4_DECLINE_WAIT_MS - 1u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                  "the configuration process restarted inside the sec 3.1 ten seconds");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);

    start_at(work_a, 1000u + IDEMIP_DHCP4_DECLINE_WAIT_MS, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// sec 3.1 point 5 puts the check after the DHCPACK, so a machine that holds no acked address has
// nothing to decline.
void test_a_decline_before_the_ack_is_refused(void)
{
    to_selecting(work_a);
    offer_in(work_a, 7200u);
    Dhcp4.decline(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// --- sec 4.4.3, DHCPINFORM ---------------------------------------------------

// sec 4.4.3: "The client places its own network address in the 'ciaddr' field. The client SHOULD NOT
// request lease time parameters", and Table 5 makes the requested address and the server identifier
// both MUST NOT for a DHCPINFORM.
//
// RFC 2131 sec 4.4.3: "DHCPINFORM messages MUST be directed to the 'DHCP server' UDP port."
void test_an_inform_carries_the_external_address_and_no_lease_options(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 0u;
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);

    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_INFORM, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32(IP_BROADCAST, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));
    TEST_ASSERT_EQUAL_HEX32(0u, get32(g_out + IDEMIP_DHCP4_MSG_OFF_YIADDR));
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_LEASE_TIME, EMBED_NULL),
                             "sec 4.4.3 asks for no lease time in a DHCPINFORM");
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_REQUESTED_IP, EMBED_NULL),
                             "Table 5 forbids a requested address in a DHCPINFORM");
    TEST_ASSERT_NULL_MESSAGE(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, EMBED_NULL),
                             "Table 5 forbids a server identifier in a DHCPINFORM");
    TEST_ASSERT_NOT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, EMBED_NULL));
}

// sec 4.4.3: "Once a DHCPACK message with an 'xid' field matching that in the client's DHCPINFORM
// message arrives from any server, the client is initialized." No lease comes with it, so no address
// and no T1 or T2 are recorded.
void test_the_ack_answering_an_inform_sets_parameters_and_no_lease(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 0u;
    Dhcp4.inform(work_a);
    build_ok(work_a);

    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_ROUTER, IP_ROUTER);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_MASK, IDEMIP_DHCP4_IO(work_a)->subnet_mask);
    TEST_ASSERT_EQUAL_HEX32(IP_ROUTER, IDEMIP_DHCP4_IO(work_a)->router);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->lease_s);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->t2_s);
}

// sec 4.4.3: "If the client does not receive a DHCPACK within a reasonable period of time (60 seconds
// or 4 tries if using timeout suggested in section 4.1)", it gives up and nothing more is owed.
void test_an_inform_gives_up_after_four_tries(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 0u;
    Dhcp4.inform(work_a);
    embed_u32 now = 0u;
    for (unsigned k = 0; k < IDEMIP_DHCP4_INFORM_TRIES; k++)
    {
        build_ok(work_a);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_INFORM, IDEMIP_DHCP4_IO(work_a)->msg_type);
        now += 70000u;
        tick_at(work_a, now, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    }
    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status,
                                  "a fifth DHCPINFORM was owed after the sec 4.4.3 four tries");
    now += 70000u;
    tick_at(work_a, now, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
}

// sec 4.4.3 informs about an address "obtained ... through some other means", so there has to be one.
void test_an_inform_without_an_address_is_refused(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = 0u;
    Dhcp4.inform(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// --- sec 4.4.5, halting ------------------------------------------------------

// sec 4.4.5's "Halt network" leaves the machine in INIT holding no address, and the same call again
// does the same thing.
void test_stop_halts_the_machine_and_repeats(void)
{
    to_bound(work_a, 7200u);
    Dhcp4.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->lease_s);

    Dhcp4.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);

    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
}

// --- build's own refusals ----------------------------------------------------

// A buffer that cannot hold RFC 1542 sec 2.1's 300-octet minimal BOOTP header can never hold a
// message, so retrying it can never succeed: that is ERR and not BUSY.
void test_build_refuses_a_buffer_shorter_than_the_bootp_minimum(void)
{
    to_selecting(work_a);
    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = IDEMIP_DHCP4_MSG_BOOTP_MIN - 1u;
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP4_IO(work_a)->len);

    IDEMIP_DHCP4_IO(work_a)->build_args.out = EMBED_NULL;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// Nothing owed is BUSY, which is a later tick and not a fault. This is the case a bool return could
// not express: OK would claim a message that is not there.
void test_build_with_nothing_owed_is_busy(void)
{
    to_bound(work_a, 7200u);
    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP4_IO(work_a)->len);
}

// --- two machines ------------------------------------------------------------

// The borrow IS the interface, so two machines run two exchanges: sec 3.6, "A client with multiple
// network interfaces must use DHCP through each interface independently."
void test_two_borrows_run_independent_exchanges(void)
{
    to_bound(work_a, 7200u);

    bind_ok(work_b, &g_cfg_b);
    start_at(work_b, 0u, 0u);
    tick_at(work_b, 1000u, 0u);
    build_ok(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_b)->state);

    // b's exchange left a's lease and state alone.
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT32(7200u, IDEMIP_DHCP4_IO(work_a)->lease_s);

    // And a message for a is not b's: b matches on its own 'xid' and hardware address.
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_b)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_b)->state);
}

// =============================================================================
// RFC 8925, the IPv6-Only Preferred option
// =============================================================================

// g_cfg_a on an interface that RFC 8925 sec 1.2 calls IPv6-only capable.
static const IdemIpDhcp4Cfg g_cfg_v6 = {.chaddr = g_mac_a,
                                        .duid = g_duid,
                                        .lease_s = 7200u,
                                        .iaid = IAID_A,
                                        .duid_len = EMBED_SIZEOF(g_duid),
                                        .netif = 0u,
                                        .htype = 1u,
                                        .hlen = 6u,
                                        .broadcast = EMBED_TRUE,
                                        .v6only = EMBED_TRUE};

// --- RFC 5969 sec 7.1.1, the 6rd option --------------------------------------

#if IDEMIP_RUNS_SIXRD
// The domain of the example of sec 7.1.1.
static const embed_u8 g_sixrd_option[IDEMIP_SIXRD_DHCP4_OPTION_MIN + 4u] = {
    8u, 32u, 0x20u, 0x01u, 0x0Du, 0xB8u, [18] = 10u, 0u, 0u, 1u, 10u, 0u, 0u, 2u};

static embed_bool asks_for_sixrd(void)
{
    embed_u8 n = 0u;
    const embed_u8 *const v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, &n);
    TEST_ASSERT_NOT_NULL(v);
    for (embed_u8 i = 0u; i < n; i++)
    {
        if (v[i] == IDEMIP_SIXRD_DHCP4_OPTION)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// A client up to its DHCPACK, which has the option in two parts where @p split is not zero.
static void sixrd_ack(embed_bool capable, embed_u8 len, embed_u8 split)
{
    static IdemIpDhcp4Cfg cfg;
    setUp();
    cfg = g_cfg_a;
    cfg.sixrd = capable;
    bind_ok(work_a, &cfg);
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 1000u, 0u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_INT(capable, asks_for_sixrd());
    offer_in(work_a, 7200u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_INT(capable, asks_for_sixrd());
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    if (split != 0u)
    {
        msg_opt(IDEMIP_SIXRD_DHCP4_OPTION, split, g_sixrd_option);
    }
    msg_opt(IDEMIP_SIXRD_DHCP4_OPTION, (embed_u8)(len - split), g_sixrd_option + split);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
}
#endif

// RFC 5969 sec 7.1.1: "The CE MUST include a Parameter Request List Option [RFC2132] for the OPTION_6RD."
//
// RFC 3396 sec 4 has a client join the parts of an option.
void test_a_6rd_router_asks_for_its_domain_and_gets_it(void)
{
#if IDEMIP_RUNS_SIXRD
    static const embed_u8 splits[3] = {0u, 1u, 19u};
    for (unsigned i = 0u; i < 3u; i++)
    {
        sixrd_ack(EMBED_TRUE, IDEMIP_SIXRD_DHCP4_OPTION_MIN, splits[i]);
        const Dhcp4Io *const io = IDEMIP_DHCP4_IO(work_a);
        TEST_ASSERT_TRUE(io->sixrd_given);
        TEST_ASSERT_EQUAL_HEX32(0x0A000001u, io->sixrd.relay);
        TEST_ASSERT_EQUAL_UINT8(8u, io->sixrd.mask_len);
        TEST_ASSERT_EQUAL_UINT8(32u, io->sixrd.prefix_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_sixrd_option + 2u, io->sixrd.prefix, IDEMIP_IP6_ADDR_LEN);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_RUNS_SIXRD is 0");
#endif
}

// RFC 5969 sec 7.1.1: "The CE MUST be able to configure the 6rd mechanism to be disabled, in which case the 6rd DHCP
// option, if received, is silently ignored." An option that is short gives no domain, and the lease stands.
void test_a_6rd_option_that_does_not_count_changes_nothing(void)
{
#if IDEMIP_RUNS_SIXRD
    sixrd_ack(EMBED_FALSE, IDEMIP_SIXRD_DHCP4_OPTION_MIN, 0u);
    TEST_ASSERT_FALSE(IDEMIP_DHCP4_IO(work_a)->sixrd_given);
    sixrd_ack(EMBED_TRUE, IDEMIP_SIXRD_DHCP4_OPTION_MIN - 1u, 0u);
    TEST_ASSERT_FALSE(IDEMIP_DHCP4_IO(work_a)->sixrd_given);
    // Two relays are valid, and a part of a second one is not.
    sixrd_ack(EMBED_TRUE, IDEMIP_SIXRD_DHCP4_OPTION_MIN + 4u, 20u);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_IO(work_a)->sixrd_given);
    TEST_ASSERT_EQUAL_HEX32(0x0A000001u, IDEMIP_DHCP4_IO(work_a)->sixrd.relay);
    sixrd_ack(EMBED_TRUE, IDEMIP_SIXRD_DHCP4_OPTION_MIN + 2u, 0u);
    TEST_ASSERT_FALSE(IDEMIP_DHCP4_IO(work_a)->sixrd_given);
    // A message with no option 212 clears the mark of the one before it.
    sixrd_ack(EMBED_TRUE, IDEMIP_SIXRD_DHCP4_OPTION_MIN, 0u);
    offer_in(work_a, 7200u);
    TEST_ASSERT_FALSE(IDEMIP_DHCP4_IO(work_a)->sixrd_given);
    // Positive control: the whole option to a router that has 6rd on.
    sixrd_ack(EMBED_TRUE, IDEMIP_SIXRD_DHCP4_OPTION_MIN, 0u);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_IO(work_a)->sixrd_given);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_RUNS_SIXRD is 0");
#endif
}

// A build with no 6rd cannot ask for the option, so it refuses a configuration that has it on.
void test_bind_takes_a_6rd_router_with_rfc_5969_alone(void)
{
    static IdemIpDhcp4Cfg cfg;
    cfg = g_cfg_a;
    cfg.sixrd = EMBED_TRUE;
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &cfg;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_RUNS_SIXRD ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// A build without RFC 8925 cannot ask for option 108, so it refuses an IPv6-only-capable interface.
void test_bind_takes_an_ipv6_only_capable_interface_with_rfc_8925_alone(void)
{
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &g_cfg_v6;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DHCP4_V6ONLY ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

#if IDEMIP_ENABLE_DHCP4_V6ONLY
// Whether the option 55 list of the built message names option 108. The list holds the five codes of
// test_the_discover_carries_the_table_5_fields, and option 108 goes last when it is there.
static embed_bool asks_for_v6only(void)
{
    embed_u8 n = 0u;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, &n);
    TEST_ASSERT_NOT_NULL(v);
    if (n == 5u)
    {
        return EMBED_FALSE;
    }
    TEST_ASSERT_EQUAL_UINT8(6u, n);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_V6ONLY, v[5]);
    return EMBED_TRUE;
}

// g_cfg_v6 bound, started, and its DHCPDISCOVER sent at 1000 ms.
static void v6_to_selecting(embed_u8 *w)
{
    bind_ok(w, &g_cfg_v6);
    start_at(w, 0u, 0u);
    tick_at(w, 1000u, 0u);
    build_ok(w);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, IDEMIP_DHCP4_IO(w)->msg_type);
}

// A DHCPOFFER that carries option 108 with @p wait_s, as RFC 8925 sec 3.3 has the server send it:
// "it SHOULD return 0.0.0.0 as the offered address".
static void v6_offer_in(embed_u8 *w, embed_u32 wait_s)
{
    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt32(IDEMIP_DHCP4_OPT_V6ONLY, wait_s);
    msg_end();
    feed(w);
}

// An ACK for IP_OFFER, with option 108 when @p wait_s is not 0.
static void v6_ack_in(embed_u8 *w, embed_u32 wait_s)
{
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    if (wait_s != 0u)
    {
        msg_opt32(IDEMIP_DHCP4_OPT_V6ONLY, wait_s);
    }
    msg_end();
    feed(w);
}

// RFC 8925 sec 3.2: "DHCPv4 clients running on IPv6-only-capable hosts SHOULD include the IPv6-Only
// Preferred option code in the Parameter Request List in DHCPDISCOVER and DHCPREQUEST messages".
// "If the client includes the IPv6-Only Preferred option code in the Parameter Request List and the
// server responds with a DHCPOFFER message without a valid IPv6-Only Preferred option, the client MUST
// proceed as normal with a DHCPREQUEST."
//
// RFC 8925 sec 3.2: "A DHCPv4 client SHOULD allow a device administrator to configure IPv6-only capability either for a
// specific interface"
// RFC 8925 sec 3.2: "MUST NOT consider the host an IPv6-only-capable host for the purpose of sending/receiving DHCPv4
// packets over any other interfaces."
// RFC 8925 sec 3.2: "The DHCPv4 client on an IPv4-requiring host MUST NOT include the IPv6-Only Preferred option code
// in the Parameter Request List of any DHCPv4 packets"
// RFC 8925 sec 3.2: "The IPv6-Only Preferred option SHOULD be included in the Parameter Request List in DHCPREQUEST
// messages"
// RFC 8925 sec 3.2: "the client MUST proceed as normal with a DHCPREQUEST."
void test_an_ipv6_only_capable_interface_asks_for_option_108_in_a_discover_and_a_request(void)
{
    v6_to_selecting(work_a);
    TEST_ASSERT_TRUE_MESSAGE(asks_for_v6only(), "the DHCPDISCOVER asked for no option 108");

    offer_in(work_a, 7200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_TRUE_MESSAGE(asks_for_v6only(), "the DHCPREQUEST asked for no option 108");
}

// sec 3.2 names the DHCPDISCOVER and the DHCPREQUEST, so a DHCPINFORM asks for no option 108, and the
// DHCPACK that answers it is read with the option ignored: "If the client did not include the
// IPv6-Only Preferred option code in the Parameter Request List in the DHCPDISCOVER or DHCPREQUEST
// message, it MUST ignore the IPv6-Only Preferred option in any messages received from the server."
void test_an_inform_asks_for_no_option_108_and_ignores_one(void)
{
    bind_ok(work_a, &g_cfg_v6);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->start_args.now_ms = 0u;
    Dhcp4.inform(work_a);
    build_ok(work_a);
    TEST_ASSERT_FALSE_MESSAGE(asks_for_v6only(), "a DHCPINFORM asked for option 108");

    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SUBNET_MASK, IP_MASK);
    msg_opt32(IDEMIP_DHCP4_OPT_V6ONLY, 1800u);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(IP_MASK, IDEMIP_DHCP4_IO(work_a)->subnet_mask);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
}

// sec 3.2: "The DHCPv4 client on an IPv4-requiring host MUST NOT include the IPv6-Only Preferred
// option code in the Parameter Request List of any DHCPv4 packets and MUST ignore that option in
// packets received from DHCPv4 servers." RFC 8925 sec 3.2, for a client that did not ask: "it MUST ignore the IPv6-Only
// Preferred option in any messages received from the server."
void test_an_ipv4_requiring_interface_ignores_option_108(void)
{
    to_selecting(work_a);
    TEST_ASSERT_FALSE_MESSAGE(asks_for_v6only(), "an IPv4-requiring interface asked for option 108");
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt32(IDEMIP_DHCP4_OPT_V6ONLY, 1800u);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
}

// sec 3.2: "the client SHOULD NOT request the IPv4 address provided in the DHCPOFFER", and "The client
// SHOULD stop the DHCPv4 configuration process for V6ONLY_WAIT seconds". The machine holds no address,
// owes no message, and start is BUSY until the wait passes.
//
// RFC 8925 sec 3.1: "The client MUST process that field as described in Section 3.2."
// RFC 8925 sec 3.4: "The time for which the client SHOULD stop the DHCPv4 configuration process."
// RFC 8925 sec 3.2: "and MUST ignore that option in packets received from DHCPv4 servers."
void test_an_offer_with_option_108_stops_the_configuration_process_for_v6only_wait(void)
{
    v6_to_selecting(work_a);
    v6_offer_in(work_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(1800u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->server_id);

    IDEMIP_DHCP4_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP4_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status, "a DHCPREQUEST was owed");

    // The offer arrived on the clock of the last tick, 1000 ms.
    start_at(work_a, 1000u + 1800000u - 1u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status, "start ran inside V6ONLY_WAIT");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    start_at(work_a, 1000u + 1800000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// sec 3.2: a value "greater than or equal to MIN_V6ONLY_WAIT" is the wait, and "Otherwise, the client
// SHOULD set the V6ONLY_WAIT timer to MIN_V6ONLY_WAIT". sec 3.4 gives MIN_V6ONLY_WAIT 300 seconds.
//
// RFC 8925 sec 3.4: "The value MUST NOT be less than MIN_V6ONLY_WAIT seconds."
void test_a_wait_under_min_v6only_wait_is_raised_to_it(void)
{
    static const struct
    {
        embed_u32 sent;
        embed_u32 want;
    } rows[] = {{0u, 300u}, {299u, 300u}, {300u, 300u}, {301u, 301u}, {0xFFFFFFFFu, 0xFFFFFFFFu}};

    TEST_ASSERT_EQUAL_UINT32(300u, IDEMIP_DHCP4_V6ONLY_WAIT_MIN_S);
    for (embed_word r = 0u; r < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); r++)
    {
        Dhcp4.clear(work_a);
        v6_to_selecting(work_a);
        v6_offer_in(work_a, rows[r].sent);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
        TEST_ASSERT_EQUAL_UINT32(rows[r].want, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
    }
}

// RFC 8925 sec 3.1: "The client MUST ignore the IPv6-Only Preferred option if the length field value is not
// 4." RFC 3396 sec 4 joins two instances into one option of 8 octets, so that is ignored too. The
// offer without a valid option goes on to a DHCPREQUEST.
void test_option_108_of_a_length_other_than_4_is_ignored(void)
{
    static const embed_u8 v[4] = {0u, 0u, 0x07u, 0x08u};
    static const embed_u8 lens[] = {3u, 5u, 8u};
    for (embed_word r = 0u; r < EMBED_SIZEOF(lens); r++)
    {
        embed_u8 wide[8];
        mmgr_buf_zero(wide, EMBED_SIZEOF(wide));
        EMBED_CALL(proxim.read, ProximusCfg, .dst = wide, .at = v, .size = EMBED_SIZEOF(v));
        Dhcp4.clear(work_a);
        v6_to_selecting(work_a);
        msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
        if (lens[r] == 8u)
        {
            msg_opt(IDEMIP_DHCP4_OPT_V6ONLY, 4u, v);
            msg_opt(IDEMIP_DHCP4_OPT_V6ONLY, 4u, v);
        }
        else
        {
            msg_opt(IDEMIP_DHCP4_OPT_V6ONLY, lens[r], wide);
        }
        msg_end();
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
        TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
    }
}

// sec 3.2: the wait lasts "for V6ONLY_WAIT seconds or until a network attachment event, whichever
// happens first". Stop is that event, so start runs at once after it.
void test_stop_ends_the_v6only_wait(void)
{
    v6_to_selecting(work_a);
    v6_offer_in(work_a, 1800u);
    TEST_ASSERT_EQUAL_UINT32(1800u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
    Dhcp4.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
    start_at(work_a, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// sec 3.2: "If the client is in the INIT-REBOOT state, it SHOULD stop the DHCPv4 configuration process
// or disable the IPv4 stack completely for V6ONLY_WAIT seconds". The DHCPREQUEST of INIT-REBOOT asks
// for option 108, and its DHCPACK arrives in REBOOTING.
void test_a_rebooting_ack_with_option_108_stops_the_configuration_process(void)
{
    bind_ok(work_a, &g_cfg_v6);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 0u, 0u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBOOTING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_TRUE_MESSAGE(asks_for_v6only(), "the INIT-REBOOT DHCPREQUEST asked for no option 108");

    v6_ack_in(work_a, 600u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(600u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->lease_s);
    start_at(work_a, 600000u - 1u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
}

// sec 3.2: "If the client is in any other state, it SHOULD continue to use the assigned IPv4 address
// until further DHCPv4 reconfiguration events." A DHCPACK with option 108 in REQUESTING and in
// RENEWING binds the lease as one without it does.
void test_an_ack_with_option_108_outside_init_reboot_keeps_the_lease(void)
{
    v6_to_selecting(work_a);
    offer_in(work_a, 7200u);
    build_ok(work_a);
    v6_ack_in(work_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP4_IO(work_a)->v6only_wait_s);

    // T1 is half of the 7200-second lease, measured from the DHCPREQUEST at 1000 ms.
    tick_at(work_a, 1000u + 3600000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
    build_ok(work_a);
    TEST_ASSERT_TRUE_MESSAGE(asks_for_v6only(), "the RENEWING DHCPREQUEST asked for no option 108");
    v6_ack_in(work_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, IDEMIP_DHCP4_IO(work_a)->offered_ip);
}
#endif

// =============================================================================
// RFC 4039, the Rapid Commit option
// =============================================================================

// g_cfg_a on an interface that asks for the two-message exchange.
static const IdemIpDhcp4Cfg g_cfg_rapid = {.chaddr = g_mac_a,
                                           .duid = g_duid,
                                           .lease_s = 7200u,
                                           .iaid = IAID_A,
                                           .duid_len = EMBED_SIZEOF(g_duid),
                                           .netif = 0u,
                                           .htype = 1u,
                                           .hlen = 6u,
                                           .broadcast = EMBED_TRUE,
                                           .rapid_commit = EMBED_TRUE};

// A build without RFC 4039 cannot send option 80, so it refuses a configuration that asks for it.
void test_bind_takes_a_rapid_commit_configuration_with_rfc_4039_alone(void)
{
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &g_cfg_rapid;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DHCP4_RAPID_COMMIT ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

// RFC 4039 sec 3: "A client and server only use this option when configured to do so." g_cfg_a does not ask for it,
// so its DHCPDISCOVER has no option 80, and a DHCPACK with one in SELECTING is discarded.
void test_a_client_that_asks_for_no_rapid_commit_sends_none_and_ignores_one(void)
{
    to_selecting(work_a);
    embed_u8 n = 0u;
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_RAPID_COMMIT, &n));
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_RAPID_COMMIT, 0u, g_msg);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
#define IP_RAPID 0xC0A80165u        // 192.168.1.101, which the rapid server commits
#define IP_RAPID_SERVER 0xC0A801FDu // that server, another one than IP_SERVER

// g_cfg_rapid bound and started at 0 ms, and its DHCPDISCOVER sent at 1000 ms.
static void rapid_to_selecting(embed_u8 *w)
{
    bind_ok(w, &g_cfg_rapid);
    start_at(w, 0u, 0u);
    tick_at(w, 1000u, 0u);
    build_ok(w);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, IDEMIP_DHCP4_IO(w)->msg_type);
}

// A DHCPACK from IP_RAPID_SERVER with option 80 of @p rapid_len octets, and with the options that the flags ask for.
static void rapid_ack_in(embed_u8 *w, embed_u8 rapid_len, embed_bool with_server, embed_bool with_lease)
{
    static const embed_u8 data[4] = {0u};
    msg_begin(XID_A, IP_RAPID, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_RAPID_COMMIT, rapid_len, data);
    if (with_lease)
    {
        msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 600u);
    }
    if (with_server)
    {
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_RAPID_SERVER);
    }
    msg_end();
    feed(w);
}

// sec 3: the client "includes a Rapid Commit option in DHCPDISCOVER messages that it sends. The client MUST NOT
// include it in any other messages." Sec 4 gives it a length of 0, and sec 3 keeps it out of the request list.
//
// RFC 4039 sec 3: "The Rapid Commit option MUST NOT appear in a Parameter Request List option [RFC2132]."
// RFC 4039 sec 4: "A client MUST include this option in a DHCPDISCOVER message"
void test_only_the_discover_carries_the_rapid_commit_option(void)
{
    rapid_to_selecting(work_a);
    embed_u8 n = 0xFFu;
    TEST_ASSERT_NOT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_RAPID_COMMIT, &n));
    TEST_ASSERT_EQUAL_UINT8(0u, n);
    const embed_u8 *const list = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, &n);
    TEST_ASSERT_NOT_NULL(list);
    for (embed_u8 i = 0u; i < n; i++)
    {
        TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_RAPID_COMMIT, list[i]);
    }

    offer_in(work_a, 7200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_RAPID_COMMIT, &n));
}

// sec 3: "if the client receives a DHCPACK message with a Rapid Commit option, it SHOULD process the DHCPACK
// immediately". The machine goes from SELECTING to BOUND, owes no message, and keeps the lease of the DHCPACK.
void test_a_rapid_ack_binds_the_lease_with_no_request(void)
{
    rapid_to_selecting(work_a);
    rapid_ack_in(work_a, 0u, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_RAPID, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_HEX32(IP_RAPID_SERVER, IDEMIP_DHCP4_IO(work_a)->server_id);
    TEST_ASSERT_EQUAL_UINT32(600u, IDEMIP_DHCP4_IO(work_a)->lease_s);
    TEST_ASSERT_EQUAL_UINT32(300u, IDEMIP_DHCP4_IO(work_a)->t1_s);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status, "a bound client owed a message");
    rapid_ack_in(work_a, 0u, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "BOUND took a second DHCPACK");
}

// A DHCPACK of another server can arrive after the client selected an offer. That server committed the binding, so the
// client takes it, with nothing of the offer. The lease runs from the DHCPDISCOVER at 1000 ms, not from the DHCPREQUEST
// at 9000 ms, so T1 of 300 seconds passes at 301000 ms.
void test_a_rapid_ack_in_requesting_replaces_the_offer_and_runs_from_the_discover(void)
{
    rapid_to_selecting(work_a);
    offer_in(work_a, 7200u);
    tick_at(work_a, 9000u, 0u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    rapid_ack_in(work_a, 0u, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_RAPID, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    TEST_ASSERT_EQUAL_HEX32(IP_RAPID_SERVER, IDEMIP_DHCP4_IO(work_a)->server_id);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, IDEMIP_DHCP4_IO(work_a)->subnet_mask, "the mask of the offer stayed");
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, IDEMIP_DHCP4_IO(work_a)->router, "the router of the offer stayed");
    tick_at(work_a, 300999u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    tick_at(work_a, 301000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
}

// The four-message exchange still completes when the server does not use rapid commit. RFC 4039 sec 3: "All other DHCP
// operations are as documented in [RFC2131]." A DHCPACK with no option 80 is discarded in SELECTING and taken in
// REQUESTING.
void test_an_ack_without_option_80_follows_rfc_2131(void)
{
    rapid_to_selecting(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);

    offer_in(work_a, 7200u);
    build_ok(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IP_MASK, IDEMIP_DHCP4_IO(work_a)->subnet_mask);
}

// Sec 4 prints a length of 0, so an option 80 with data is no Rapid Commit option. RFC 2131 Table 3 makes the server
// identifier and the lease time a MUST in a DHCPACK, and no offer supplied either one.
void test_a_malformed_rapid_ack_is_discarded(void)
{
    rapid_to_selecting(work_a);
    rapid_ack_in(work_a, 2u, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "an option 80 with data was taken");
    rapid_ack_in(work_a, 0u, EMBED_FALSE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "a DHCPACK named no server");
    rapid_ack_in(work_a, 0u, EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "a DHCPACK had no lease time");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    rapid_ack_in(work_a, 0u, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
}

// A DHCPACK answers a DHCPDISCOVER that went out. Before the first one of a start, there is nothing to answer, and a
// DHCPDISCOVER of the exchange before the stop does not count.
void test_a_rapid_ack_before_the_discover_is_discarded(void)
{
    rapid_to_selecting(work_a);
    Dhcp4.stop(work_a);
    start_at(work_a, 2000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
    rapid_ack_in(work_a, 0u, EMBED_TRUE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_SELECTING, IDEMIP_DHCP4_IO(work_a)->state);
}

// Sec 3.1 step 5: "If the client detects that the address is already in use (e.g., through the use of ARP), the client
// MUST send a DHCPDECLINE message to the server". The server is the one that the rapid DHCPACK named.
void test_a_decline_after_a_rapid_ack_names_its_server(void)
{
    rapid_to_selecting(work_a);
    rapid_ack_in(work_a, 0u, EMBED_TRUE, EMBED_TRUE);
    Dhcp4.decline(work_a);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DECLINE, IDEMIP_DHCP4_IO(work_a)->msg_type);
    embed_u8 n = 0u;
    const embed_u8 *v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_SERVER_ID, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_HEX32(IP_RAPID_SERVER, get32(v));
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_RAPID_COMMIT, &n));
}
#endif

// =============================================================================
// RFC 4702, the Client FQDN option
// =============================================================================

// "host.example.com" in the RFC 1035 sec 3.1 wire format, and the partial name "host".
static const embed_u8 g_fqdn[18] = {4u,  'h', 'o', 's', 't', 7u,  'e', 'x', 'a',
                                    'm', 'p', 'l', 'e', 3u,  'c', 'o', 'm', 0u};
#define FQDN_PARTIAL_LEN 5u

// g_cfg_a with the name of @p len octets, and @p update for the DNS updates.
static IdemIpDhcp4Cfg fqdn_cfg(const embed_u8 *name, embed_u16 len, IdemIpDhcp4FqdnUpdate update)
{
    IdemIpDhcp4Cfg cfg = g_cfg_a;
    cfg.fqdn = name;
    cfg.fqdn_len = len;
    cfg.fqdn_update = update;
    return cfg;
}

// A build without RFC 4702 cannot send option 81, so it refuses a configuration that asks for it.
void test_bind_takes_a_client_fqdn_with_rfc_4702_alone(void)
{
    const IdemIpDhcp4Cfg cfg = fqdn_cfg(g_fqdn, EMBED_SIZEOF(g_fqdn), IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &cfg;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DHCP4_FQDN ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

#if IDEMIP_ENABLE_DHCP4_FQDN
static IdemIpDhcp4Cfg g_cfg_fqdn; // the machine holds its address, so it is static

// A name of @p len octets in labels of 63 at most, with no zero-length label. @p len is not 1 past a multiple of 64.
static void long_name(embed_u8 *name, embed_u16 len)
{
    embed_u16 at = 0u;
    while (at < len)
    {
        const embed_u16 left = (embed_u16)(len - at - 1u);
        const embed_u8 label = (embed_u8)((left > 63u) ? 63u : left);
        name[at] = label;
        for (embed_u16 i = 1u; i <= label; i++)
        {
            name[at + i] = (embed_u8)('a' + ((at + i) % 26u));
        }
        at = (embed_u16)(at + 1u + label);
    }
}

// The machine bound to @p cfg, and its DHCPDISCOVER sent at 1000 ms.
static void fqdn_to_selecting(IdemIpDhcp4Cfg cfg)
{
    g_cfg_fqdn = cfg;
    bind_ok(work_a, &g_cfg_fqdn);
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 1000u, 0u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_DISCOVER, IDEMIP_DHCP4_IO(work_a)->msg_type);
}

// The option 81 of the built message has @p flags, two RCODE octets of 0 and the name.
static void check_fqdn(embed_u8 flags, const embed_u8 *name, embed_u8 len)
{
    embed_u8 n = 0u;
    const embed_u8 *const v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_FQDN, &n);
    TEST_ASSERT_NOT_NULL(v);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_FQDN_HEAD + len, n);
    TEST_ASSERT_EQUAL_HEX8(flags, v[0]);
    TEST_ASSERT_EQUAL_HEX8(0u, v[1]);
    TEST_ASSERT_EQUAL_HEX8(0u, v[2]);
    if (len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(name, v + IDEMIP_DHCP4_FQDN_HEAD, len);
    }
}

// A DHCPOFFER or a DHCPACK with an option 81 of @p len octets.
static void fqdn_reply_in(embed_u8 type, const embed_u8 *option, embed_u8 len)
{
    msg_begin(XID_A, IP_OFFER, type, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_FQDN, len, option);
    msg_end();
    g_msg_len = (g_msg_at > g_msg_len) ? g_msg_at : g_msg_len;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status, "an option 81 cost the client its lease");
}

// The message reported no option 81.
static void check_no_fqdn(const char *why)
{
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, IDEMIP_DHCP4_IO(work_a)->fqdn_flags, why);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DHCP4_IO(work_a)->fqdn_len, why);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DHCP4_IO(work_a)->fqdn_total, why);
}

// RFC 4702 sec 2: "If a client sends the Client FQDN option in its DHCPDISCOVER message, it MUST send the option in
// subsequent DHCPREQUEST messages". Sec 3.3: "The "S" bit in the Flags field in the option MUST be 1", and a
// DHCPRELEASE has no part in it.
//
// RFC 4702 sec 2.1: "A client sets the bit to 0 to indicate the server SHOULD NOT perform the updates and 1 to indicate
// the server SHOULD perform the updates."
// RFC 4702 sec 2.1: "A client MUST set this bit to 0."
// RFC 4702 sec 2.1: "or to 1 to request that the server SHOULD NOT perform any DNS updates."
// RFC 4702 sec 2.1: "This encoding SHOULD be used by clients and MUST be supported by servers."
// RFC 4702 sec 2.1: "DHCP clients and servers that send the Client FQDN option MUST clear the MBZ bits, and they MUST
// ignore these bits."
// RFC 4702 sec 2.2: "A client SHOULD set these to 0 when sending the option and SHOULD ignore them on receipt."
// RFC 4702 sec 2.3: "If the DHCP client uses the canonical wire format, it MUST set the "E" bit in the Flags field to
// 1."
// RFC 4702 sec 2.3: "the client and server MUST NOT alter the Domain Name field contents unless the FQDN has actually
// changed."
// RFC 4702 sec 3.2: "the client MUST include the Client FQDN option in the DHCPREQUEST message originated by the
// client."
// RFC 4702 sec 3.3: "the client SHOULD include the Client FQDN option in its DHCPREQUEST message"
// RFC 4702 sec 3.3: "The "S" bit in the Flags field in the option MUST be 1, and the "O" and "N" bits MUST be 0."
// RFC 4702 sec 2.1: "A client sets this bit to 0 to request that the server SHOULD perform updates"
// RFC 4702 sec 3.3: "in the option MUST be 1, and the 'O' and 'N' bits MUST be 0."
void test_the_discover_and_the_request_carry_the_client_fqdn(void)
{
    fqdn_to_selecting(fqdn_cfg(g_fqdn, EMBED_SIZEOF(g_fqdn), IDEMIP_DHCP4_FQDN_UPDATE_SERVER));
    check_fqdn(IDEMIP_DHCP4_FQDN_E | IDEMIP_DHCP4_FQDN_S, g_fqdn, EMBED_SIZEOF(g_fqdn));
    offer_in(work_a, 7200u);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    check_fqdn(IDEMIP_DHCP4_FQDN_E | IDEMIP_DHCP4_FQDN_S, g_fqdn, EMBED_SIZEOF(g_fqdn));
    static const embed_u8 reply[3] = {IDEMIP_DHCP4_FQDN_E, 255u, 255u};
    fqdn_reply_in((embed_u8)IDEMIP_DHCP4_ACK, reply, EMBED_SIZEOF(reply));
    Dhcp4.release(work_a);
    build_ok(work_a);
    embed_u8 n = 0u;
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_FQDN, &n));
}

// Sec 3.2: for a client that updates its own A RR, "The "S", "O", and "N" bits in the Flags field in the option MUST be
// 0." Sec 3.4: for no server updates, "The "N" bit in the Flags field in the option MUST be 1". Sec 2.3 lets the name
// be partial, or empty.
//
// RFC 4702 sec 2.1: "A client sets the bit to 0 to indicate the server SHOULD NOT perform the updates and 1 to indicate
// the server SHOULD perform the updates."
// RFC 4702 sec 2.1: "or to 1 to request that the server SHOULD NOT perform any DNS updates."
// RFC 4702 sec 3.2: "The "S", "O", and "N" bits in the Flags field in the option MUST be 0."
// RFC 4702 sec 3.4: "the client SHOULD include the Client FQDN option in its DHCPREQUEST message"
// RFC 4702 sec 3.4: "The "N" bit in the Flags field in the option MUST be 1, and the "S" and "O" bits MUST be 0."
// RFC 4702 sec 2.1: "If the 'N' bit is 1, the 'S' bit MUST be 0."
// RFC 4702 sec 3.4: "in the option MUST be 1, and the 'S' and 'O' bits MUST be 0."
void test_the_flags_follow_who_updates_the_dns(void)
{
    fqdn_to_selecting(fqdn_cfg(g_fqdn, FQDN_PARTIAL_LEN, IDEMIP_DHCP4_FQDN_UPDATE_CLIENT));
    check_fqdn(IDEMIP_DHCP4_FQDN_E, g_fqdn, FQDN_PARTIAL_LEN);
    Dhcp4.clear(work_a);
    fqdn_to_selecting(fqdn_cfg(EMBED_NULL, 0u, IDEMIP_DHCP4_FQDN_UPDATE_OFF));
    check_fqdn(IDEMIP_DHCP4_FQDN_E | IDEMIP_DHCP4_FQDN_N, EMBED_NULL, 0u);
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    embed_u8 n = 0u;
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_FQDN, &n));
}

// RFC 3396 sec 4: an option longer than 255 octets goes in more than one instance, in order. The 3 octets ahead of a
// name of 254 octets take it past that. A 3-octet DUID leaves room for the message under 548 octets.
//
// RFC 3396 sec 1: "We specify here the ordering that MUST be used by DHCP protocol agents when sending options with
// more than 255 bytes."
// RFC 3396 sec 1: "This method also MUST be used for splitting options that are shorter than 255 bytes, if for some
// reason the encoding agent needs to do so."
// RFC 3396 sec 4: "In this case, the encoding agent MUST follow the algorithm specified here."
// RFC 3396 sec 4: "A DHCP protocol agent SHOULD NOT split an option as described in this document unless it has no
// choice, or it knows that its peer can properly handle split options."
// RFC 3396 sec 6: "The split portions of the option MUST be stored in the aggregate option buffer in sequential order -
// the first split portion MUST be stored first in the aggregate option buffer, then the second portion, and so on."
// RFC 3396 sec 6: "Each split portion of an option MUST be stored in the aggregate option buffer as if it were a normal
// variable-length option as described in RFC 2132 [4]."
// RFC 3396 sec 6: "The length fields of each split portion of the option MUST add up to the total length of the option
// data."
// RFC 3396 sec 6: "For any given option being split, the option code field in each split portion MUST be the same."
void test_a_long_name_goes_in_two_instances(void)
{
    static embed_u8 name[254];
    long_name(name, EMBED_SIZEOF(name));
    IdemIpDhcp4Cfg cfg = fqdn_cfg(name, EMBED_SIZEOF(name), IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    cfg.duid_len = IDEMIP_DHCP4_DUID_MIN;
    fqdn_to_selecting(cfg);
    TEST_ASSERT_TRUE(IDEMIP_DHCP4_IO(work_a)->len <= IDEMIP_DHCP4_MSG_SEND_MAX);
    check_fqdn(IDEMIP_DHCP4_FQDN_E | IDEMIP_DHCP4_FQDN_S, name, 252u);
    embed_u8 n = 0u;
    const embed_u8 *const v = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_FQDN, &n);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OPT_FQDN, v[255]);
    TEST_ASSERT_EQUAL_UINT8(2u, v[256]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(name + 252, v + 257, 2u);
}

// Bind refuses a name that is not whole labels, a name with no octets to read, a name past 255 octets, a value that is
// no choice of sec 3, and a message past 548 octets.
//
// RFC 4702 sec 2.3: "The data in the Domain Name field SHOULD appear in canonical wire format"
void test_bind_refuses_an_unusable_client_fqdn(void)
{
    static const embed_u8 pointer[2] = {0xC0u, 0x0Cu};
    static const embed_u8 early_root[3] = {0u, 1u, 'a'};
    static embed_u8 name[256];
    long_name(name, 254u);
    IdemIpDhcp4Cfg bad[7];
    bad[0] = fqdn_cfg(g_fqdn, 4u, IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    bad[1] = fqdn_cfg(pointer, EMBED_SIZEOF(pointer), IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    bad[2] = fqdn_cfg(early_root, EMBED_SIZEOF(early_root), IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    bad[3] = fqdn_cfg(EMBED_NULL, 5u, IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    bad[4] = fqdn_cfg(name, 256u, IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    bad[5] = fqdn_cfg(g_fqdn, EMBED_SIZEOF(g_fqdn), (IdemIpDhcp4FqdnUpdate)(IDEMIP_DHCP4_FQDN_UPDATE_OFF + 1));
    bad[6] = fqdn_cfg(name, 254u, IDEMIP_DHCP4_FQDN_UPDATE_SERVER);
    static embed_u8 duid[IDEMIP_DHCP4_DUID_MAX];
    bad[6].duid = duid;
    bad[6].duid_len = EMBED_SIZEOF(duid);
    // With no client identifier the message holds the longest name, so the last case needs that option.
    const embed_word cases = IDEMIP_ENABLE_DHCP4_CLIENT_ID ? 7u : 6u;
    for (embed_word i = 0u; i < cases; i++)
    {
        IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &bad[i];
        Dhcp4.bind(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    }
}

// Sec 4: "The server SHOULD send its notion of the complete FQDN for the client in the Domain Name field." The client
// reports that name with the assigned flags of the server, and sec 2.1 has it ignore the MBZ bits. The next message
// with no option 81 reports none.
//
// RFC 4702 sec 2.1: "DHCP clients and servers that send the Client FQDN option MUST clear the MBZ bits, and they MUST
// ignore these bits."
// RFC 4702 sec 2.2: "A client SHOULD set these to 0 when sending the option and SHOULD ignore them on receipt."
void test_a_reply_reports_the_flags_and_the_name_of_the_server(void)
{
    embed_u8 option[IDEMIP_DHCP4_FQDN_HEAD + EMBED_SIZEOF(g_fqdn)] = {
        0xF0u | IDEMIP_DHCP4_FQDN_E | IDEMIP_DHCP4_FQDN_O | IDEMIP_DHCP4_FQDN_S, 255u, 255u};
    EMBED_CALL(proxim.read, ProximusCfg, .dst = option + IDEMIP_DHCP4_FQDN_HEAD, .at = g_fqdn,
               .size = EMBED_SIZEOF(g_fqdn));
    fqdn_to_selecting(fqdn_cfg(g_fqdn, FQDN_PARTIAL_LEN, IDEMIP_DHCP4_FQDN_UPDATE_CLIENT));
    fqdn_reply_in((embed_u8)IDEMIP_DHCP4_OFFER, option, EMBED_SIZEOF(option));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP4_FQDN_E | IDEMIP_DHCP4_FQDN_O | IDEMIP_DHCP4_FQDN_S,
                           IDEMIP_DHCP4_IO(work_a)->fqdn_flags);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(g_fqdn), IDEMIP_DHCP4_IO(work_a)->fqdn_len);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(g_fqdn), IDEMIP_DHCP4_IO(work_a)->fqdn_total);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_fqdn, IDEMIP_DHCP4_IO(work_a)->fqdn, EMBED_SIZEOF(g_fqdn));

    build_ok(work_a);
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 7200u);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    check_no_fqdn("the name of the offer stayed");
}

// Sec 2: "DHCP clients and servers supporting this option MUST implement DHCP option concatenation". The name is whole
// only when both instances are joined.
//
// RFC 4702 sec 2: "DHCP clients and servers supporting this option MUST implement DHCP option concatenation"
// RFC 1542 sec 2.1: "are larger than the minimum size specified by [1] MUST also be accepted."
void test_an_option_81_in_two_instances_is_joined(void)
{
    static const embed_u8 head[5] = {IDEMIP_DHCP4_FQDN_E, 255u, 255u, 4u, 'h'};
    fqdn_to_selecting(fqdn_cfg(g_fqdn, FQDN_PARTIAL_LEN, IDEMIP_DHCP4_FQDN_UPDATE_SERVER));
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_FQDN, EMBED_SIZEOF(head), head);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_FQDN, (embed_u8)(EMBED_SIZEOF(g_fqdn) - 2u), g_fqdn + 2);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(g_fqdn), IDEMIP_DHCP4_IO(work_a)->fqdn_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_fqdn, IDEMIP_DHCP4_IO(work_a)->fqdn, EMBED_SIZEOF(g_fqdn));
}

// An option 81 under 3 octets, one in the deprecated ASCII encoding and one whose name is not whole labels are each
// ignored, and the lease stands. A client that sent no option 81 ignores a good one.
//
// The ASCII name "0" and 48 more characters is also one whole label, because "0" is 48. The E bit alone has the two
// apart, and the same octets with it are a name.
//
// RFC 4702 sec 2.1: "A server MUST use the same encoding as that used by the client."
// RFC 4702 sec 2.3.1: "The use of ASCII encoding in this option SHOULD be considered deprecated."
void test_an_unusable_option_81_is_ignored_and_the_lease_stands(void)
{
    static const embed_u8 brief[2] = {IDEMIP_DHCP4_FQDN_E, 255u};
    static embed_u8 ascii[IDEMIP_DHCP4_FQDN_HEAD + 1u + '0'];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ascii, .val = 'a', .bytes = EMBED_SIZEOF(ascii));
    ascii[0] = IDEMIP_DHCP4_FQDN_S;
    ascii[IDEMIP_DHCP4_FQDN_HEAD] = '0';
    static const embed_u8 cut[5] = {IDEMIP_DHCP4_FQDN_E, 255u, 255u, 4u, 'h'};
    static const embed_u8 good[5] = {IDEMIP_DHCP4_FQDN_E, 255u, 255u, 1u, 'h'};
    const embed_u8 *const option[3] = {brief, ascii, cut};
    static const embed_u8 len[3] = {EMBED_SIZEOF(brief), EMBED_SIZEOF(ascii), EMBED_SIZEOF(cut)};
    for (embed_word i = 0u; i < 3u; i++)
    {
        Dhcp4.clear(work_a);
        fqdn_to_selecting(fqdn_cfg(g_fqdn, FQDN_PARTIAL_LEN, IDEMIP_DHCP4_FQDN_UPDATE_SERVER));
        fqdn_reply_in((embed_u8)IDEMIP_DHCP4_OFFER, option[i], len[i]);
        check_no_fqdn("an unusable option 81 was reported");
    }
    Dhcp4.clear(work_a);
    fqdn_to_selecting(fqdn_cfg(g_fqdn, FQDN_PARTIAL_LEN, IDEMIP_DHCP4_FQDN_UPDATE_SERVER));
    ascii[0] |= IDEMIP_DHCP4_FQDN_E;
    fqdn_reply_in((embed_u8)IDEMIP_DHCP4_OFFER, ascii, EMBED_SIZEOF(ascii));
    TEST_ASSERT_EQUAL_UINT16(1u + '0', IDEMIP_DHCP4_IO(work_a)->fqdn_len);
    Dhcp4.clear(work_a);
    to_selecting(work_a);
    fqdn_reply_in((embed_u8)IDEMIP_DHCP4_OFFER, good, EMBED_SIZEOF(good));
    check_no_fqdn("a client with no option 81 of its own reported one");
}

// A name past IDEMIP_DHCP4_FQDN_MAX octets is reported by its length alone, because a cut name is another name.
void test_a_name_past_its_bound_reports_its_length_alone(void)
{
    static embed_u8 option[IDEMIP_DHCP4_FQDN_HEAD + 200u];
    option[0] = IDEMIP_DHCP4_FQDN_E;
    fqdn_to_selecting(fqdn_cfg(g_fqdn, FQDN_PARTIAL_LEN, IDEMIP_DHCP4_FQDN_UPDATE_SERVER));
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_opt(IDEMIP_DHCP4_OPT_FQDN, EMBED_SIZEOF(option), option);
    msg_opt(IDEMIP_DHCP4_OPT_FQDN, 100u, option + 1);
    msg_end();
    g_msg_len = g_msg_at;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP4_FQDN_E, IDEMIP_DHCP4_IO(work_a)->fqdn_flags);
    TEST_ASSERT_EQUAL_UINT16(300u, IDEMIP_DHCP4_IO(work_a)->fqdn_total);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DHCP4_IO(work_a)->fqdn_len);
}
#endif

// --- RFC 3203 and RFC 6704, the DHCPFORCERENEW ----------------------------------

static const IdemIpDhcp4Cfg g_cfg_renew = {.chaddr = g_mac_a,
                                           .duid = g_duid,
                                           .iaid = IAID_A,
                                           .duid_len = (embed_u16)EMBED_SIZEOF(g_duid),
                                           .netif = 0u,
                                           .htype = 1u,
                                           .hlen = 6u,
                                           .forcerenew = EMBED_TRUE};

// A build without RFC 6704 cannot check a DHCPFORCERENEW, so it refuses a configuration that asks for one.
void test_bind_takes_forcerenew_with_rfc_6704_alone(void)
{
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &g_cfg_renew;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DHCP4_FORCERENEW ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
}

#if IDEMIP_ENABLE_DHCP4_FORCERENEW
#define IP_SERVER2 0xC0A801FDu
#define XID_SERVER 0x0BADF00Du // a DHCPFORCERENEW carries an 'xid' of the server

static const embed_u8 g_nonce[16] = {0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
                                     0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F};
static const embed_u8 g_nonce2[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                      0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
static const embed_u8 g_capable[1] = {IDEMIP_DHCP4_AUTH_HMAC_MD5};

// The data of option 90, RFC 6704 sec 3.1.2, for a counter below 256.
static embed_u8 g_auth[IDEMIP_DHCP4_AUTH_LEN];

static void auth_fill(embed_u8 type, embed_u8 replay, const embed_u8 *value)
{
    mmgr_buf_zero(g_auth, EMBED_SIZEOF(g_auth));
    g_auth[IDEMIP_DHCP4_AUTH_OFF_PROTOCOL] = IDEMIP_DHCP4_AUTH_PROTOCOL_KEY;
    g_auth[IDEMIP_DHCP4_AUTH_OFF_ALGORITHM] = IDEMIP_DHCP4_AUTH_HMAC_MD5;
    g_auth[IDEMIP_DHCP4_AUTH_OFF_REPLAY + 7u] = replay;
    g_auth[IDEMIP_DHCP4_AUTH_OFF_TYPE] = type;
    if (value != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = g_auth + IDEMIP_DHCP4_AUTH_OFF_VALUE, .at = value, .size = 16u);
    }
}

static void renew_to_selecting(const IdemIpDhcp4Cfg *cfg)
{
    bind_ok(work_a, cfg);
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 1000u, 0u);
    build_ok(work_a);
}

// A DHCPOFFER, with the @p len octets at @p capable as option 145 when there are some.
static void renew_offer_in(const embed_u8 *capable, embed_u8 len)
{
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_OFFER, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 3600u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    if (len != 0u)
    {
        msg_opt(IDEMIP_DHCP4_OPT_NONCE_CAPABLE, len, capable);
    }
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REQUESTING, IDEMIP_DHCP4_IO(work_a)->state);
    build_ok(work_a);
}

// A DHCPACK of @p server, with g_auth as option 90 when @p auth_len is not zero.
static void renew_ack_in(embed_u32 server, embed_u32 lease_s, embed_u8 auth_len)
{
    msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, lease_s);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, server);
    if (auth_len != 0u)
    {
        msg_opt(IDEMIP_DHCP4_OPT_AUTH, auth_len, g_auth);
    }
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
}

// BOUND, with g_nonce from IP_SERVER at counter 5 and a lease of @p lease_s seconds from 1000 ms.
static void renew_to_bound(embed_u32 lease_s)
{
    renew_to_selecting(&g_cfg_renew);
    renew_offer_in(g_capable, EMBED_SIZEOF(g_capable));
    auth_fill(IDEMIP_DHCP4_AUTH_TYPE_NONCE, 5u, g_nonce);
    renew_ack_in(IP_SERVER, lease_s, EMBED_SIZEOF(g_auth));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
}

// A DHCPFORCERENEW in g_msg, signed under @p nonce as RFC 6704 sec 3.1.3 has the server do it.
static embed_u8 *force_begin(embed_u8 replay, const embed_u8 *nonce)
{
    static embed_u64 hash_words[(IDEMIP_MD5_WORK_BYTES + 7u) / 8u];
    embed_u8 *const hash = (embed_u8 *)(void *)hash_words;
    msg_begin(XID_SERVER, 0u, (embed_u8)IDEMIP_DHCP4_FORCERENEW, g_mac_a);
    auth_fill(IDEMIP_DHCP4_AUTH_TYPE_DIGEST, replay, EMBED_NULL);
    embed_u8 *const digest = g_msg + g_msg_at + 2u + IDEMIP_DHCP4_AUTH_OFF_VALUE;
    msg_opt(IDEMIP_DHCP4_OPT_AUTH, EMBED_SIZEOF(g_auth), g_auth);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    md5.hmac_begin(hash, nonce, 16u);
    md5.take(hash, g_msg, g_msg_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = digest, .at = md5.hmac_finish(hash), .size = 16u);
    return digest;
}

static void force_feed(IdemIpStatus status, IdemIpDhcp4State state, const char *why)
{
    IDEMIP_DHCP4_IO(work_a)->input_args.unicast = EMBED_TRUE;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(status, IDEMIP_DHCP4_IO(work_a)->status, why);
    TEST_ASSERT_EQUAL_INT_MESSAGE(state, IDEMIP_DHCP4_IO(work_a)->state, why);
}

static embed_bool sends_capable(void)
{
    embed_u8 len = 0u;
    const embed_u8 *const option = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_NONCE_CAPABLE, &len);
    return (option != EMBED_NULL && len == 1u && option[0] == IDEMIP_DHCP4_AUTH_HMAC_MD5) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 6704 sec 3.1.4: the client includes option 145 "in all DHCP Discover and Request messages". No other message, and
// no message of a client that is not configured for it, carries the option.
//
// RFC 6704 sec 3.1.1: "A DHCP client MUST NOT send DHCP messages with authentication options where the protocol value
// is Forcerenew Nonce Authentication." RFC 6704 sec 3.1.3: "The DHCP Discovery or Request message from the client MUST
// contain the FORCERENEW_NONCE_CAPABLE (145) option if the Forcerenew Nonce Protocol is to be used by the server."
void test_the_discover_and_the_request_carry_option_145(void)
{
    renew_to_selecting(&g_cfg_renew);
    TEST_ASSERT_TRUE(sends_capable());
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_AUTH, EMBED_NULL));
    renew_offer_in(g_capable, EMBED_SIZEOF(g_capable));
    TEST_ASSERT_TRUE(sends_capable());
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_AUTH, EMBED_NULL));
    auth_fill(IDEMIP_DHCP4_AUTH_TYPE_NONCE, 5u, g_nonce);
    renew_ack_in(IP_SERVER, 3600u, EMBED_SIZEOF(g_auth));
    Dhcp4.release(work_a);
    build_ok(work_a);
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_NONCE_CAPABLE, EMBED_NULL));

    Dhcp4.clear(work_a);
    to_selecting(work_a);
    TEST_ASSERT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_NONCE_CAPABLE, EMBED_NULL));
}

// RFC 3203 sec 2.2: the client "will change its state to the RENEW state, and will then try to renew its lease". The
// DHCPREQUEST is the unicast one of T1. A relay can change 'hops' and 'giaddr', and RFC 3118 sec 3 hashes them as zero.
// The answer to the renewal has no nonce, so the first one stays good, and its counter must rise.
//
// RFC 6704 sec 3.1.4: "The client MUST record the Forcerenew Nonce from any valid ACK it receives, if the ACK contains
// one."
// RFC 3118 sec 2: "If the RDM field contains 0x00, the replay detection field MUST be set to the value of a
// monotonically increasing counter." RFC 3118 sec 2: "This method MUST be supported by all protocols." RFC 3118 sec 3:
// "Because a DHCP relay agent may alter the values of the 'giaddr' and 'hops' fields in the DHCP message, the contents
// of those two fields MUST be set to zero for the computation of any hash function over the message header."
void test_a_signed_forcerenew_starts_a_renewal(void)
{
    renew_to_bound(3600u);
    (void)force_begin(6u, g_nonce);
    g_msg[IDEMIP_DHCP4_MSG_OFF_HOPS] = 1u;
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_GIADDR, IP_ROUTER);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "a signed DHCPFORCERENEW was refused");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_FORCERENEW, IDEMIP_DHCP4_IO(work_a)->msg_type);
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_REQUEST, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(IP_OFFER, get32(g_out + IDEMIP_DHCP4_MSG_OFF_CIADDR));
    TEST_ASSERT_TRUE(sends_capable());

    renew_ack_in(IP_SERVER, 3600u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    (void)force_begin(6u, g_nonce);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "a replayed DHCPFORCERENEW was taken");
    (void)force_begin(7u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "the nonce did not outlast a renewal");
}

// RFC 6704 sec 5: "FORCERENEW messages failing the authentication should be silently discarded by the client." RFC 3203
// sec 2.2 discards one that is not unicast. Each of these leaves the lease as it was.
//
// RFC 6704 sec 3: "The Forcerenew message MUST be authenticated using either"
// RFC 6704 sec 5: "the FORCERENEW message MUST be authenticated using the procedures"
void test_a_forcerenew_that_fails_a_check_is_discarded(void)
{
    renew_to_bound(3600u);
    (void)force_begin(6u, g_nonce);
    IDEMIP_DHCP4_IO(work_a)->input_args.unicast = EMBED_FALSE;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status, "one that was not unicast was taken");

    for (embed_word at = 0u; at < 16u; at++)
    {
        force_begin(6u, g_nonce)[at] ^= 0x01u;
        force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "a wrong digest was taken");
    }
    (void)force_begin(6u, g_nonce2);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "another key was taken");
    (void)force_begin(6u, g_nonce);
    g_msg[g_msg_len - 1u] ^= 0x01u;
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "a message changed behind its digest was taken");
    (void)force_begin(5u, g_nonce);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "the counter of the DHCPACK was taken again");

    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_FORCERENEW, g_mac_a);
    msg_end();
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "one with no option 90 was taken");

    // The same octets in two instances give no one place for the digest.
    auth_fill(IDEMIP_DHCP4_AUTH_TYPE_DIGEST, 6u, g_nonce);
    msg_begin(XID_A, 0u, (embed_u8)IDEMIP_DHCP4_FORCERENEW, g_mac_a);
    msg_opt(IDEMIP_DHCP4_OPT_AUTH, EMBED_SIZEOF(g_auth), g_auth);
    msg_opt(IDEMIP_DHCP4_OPT_AUTH, EMBED_SIZEOF(g_auth), g_auth);
    msg_end();
    g_msg_len = g_msg_at;
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "one with two options 90 was taken");

    // A held nonce lets a foreign 'xid' as far as the type, and no other type goes further.
    msg_begin(XID_SERVER, IP_OFFER, (embed_u8)IDEMIP_DHCP4_NAK, g_mac_a);
    msg_end();
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "a DHCPNAK with a foreign 'xid' was read");

    (void)force_begin(6u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "the refused messages changed the machine");
}

// A client that did not ask for it takes no nonce, and a client with no lease holds none. Both discard the message.
void test_a_forcerenew_with_no_nonce_held_is_discarded(void)
{
    to_selecting(work_a);
    renew_offer_in(g_capable, EMBED_SIZEOF(g_capable));
    auth_fill(IDEMIP_DHCP4_AUTH_TYPE_NONCE, 5u, g_nonce);
    renew_ack_in(IP_SERVER, 3600u, EMBED_SIZEOF(g_auth));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    (void)force_begin(6u, g_nonce);
    put32(g_msg + IDEMIP_DHCP4_MSG_OFF_XID, XID_A);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "a client that did not ask was renewed");

    Dhcp4.clear(work_a);
    renew_to_bound(3600u);
    Dhcp4.stop(work_a);
    (void)force_begin(6u, g_nonce);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_INIT, "a machine with no lease was renewed");
}

// A machine that has a DHCPRELEASE to send gives the lease up, so it does not renew it.
void test_a_forcerenew_does_not_replace_an_owed_release(void)
{
    renew_to_bound(3600u);
    Dhcp4.release(work_a);
    (void)force_begin(6u, g_nonce);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "a DHCPFORCERENEW replaced the DHCPRELEASE");
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_RELEASE, IDEMIP_DHCP4_IO(work_a)->msg_type);
}

// In RENEWING the request goes out at once and not at the end of the wait. It also does with the request still to send.
// In REBINDING it goes to the server once, and the next tick, past T2, broadcasts again.
void test_a_forcerenew_in_renewing_and_in_rebinding_asks_at_once(void)
{
    renew_to_bound(3600u);
    tick_at(work_a, 1801000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
    (void)force_begin(6u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "one with a request to send was refused");
    build_ok(work_a);
    Dhcp4.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
    (void)force_begin(7u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "one in RENEWING was refused");
    build_ok(work_a);

    tick_at(work_a, 3151000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBINDING, IDEMIP_DHCP4_IO(work_a)->state);
    build_ok(work_a);
    (void)force_begin(8u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "one in REBINDING was refused");
    build_ok(work_a);
    TEST_ASSERT_EQUAL_HEX32(IP_SERVER, IDEMIP_DHCP4_IO(work_a)->dst);
    tick_at(work_a, 3151001u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBINDING, IDEMIP_DHCP4_IO(work_a)->state);
}

// An infinite lease has no T1, so a DHCPFORCERENEW is the only thing that renews it. RFC 2131 sec 4.4.5 gives the wait
// its minimum of 60 seconds.
void test_a_forcerenew_renews_an_infinite_lease(void)
{
    renew_to_bound(IDEMIP_DHCP4_TIME_INFINITE);
    (void)force_begin(6u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "an infinite lease was not renewed");
    build_ok(work_a);
    tick_at(work_a, 60999u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP4_IO(work_a)->status);
    tick_at(work_a, 63000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_RENEWING, IDEMIP_DHCP4_IO(work_a)->state);
}

// RFC 6704 sec 3.1.4: a DHCPACK that "omits a valid DHCP authentication option", from a server whose offer had option
// 145, returns the client to INIT. Each row breaks one field of a good option, and the last leaves it out.
//
// RFC 6704 sec 3.1.4: "The client MUST validate the DHCP ACK message contains a Forcerenew Nonce in a DHCP
// authentication option."
void test_an_ack_without_the_nonce_its_offer_promised_returns_to_init(void)
{
    static const embed_u8 field[4] = {IDEMIP_DHCP4_AUTH_OFF_PROTOCOL, IDEMIP_DHCP4_AUTH_OFF_ALGORITHM,
                                      IDEMIP_DHCP4_AUTH_OFF_RDM, IDEMIP_DHCP4_AUTH_OFF_TYPE};
    for (embed_word i = 0u; i < 6u; i++)
    {
        Dhcp4.clear(work_a);
        renew_to_selecting(&g_cfg_renew);
        renew_offer_in(g_capable, EMBED_SIZEOF(g_capable));
        auth_fill(IDEMIP_DHCP4_AUTH_TYPE_NONCE, 5u, g_nonce);
        if (i < 4u)
        {
            g_auth[field[i]] = 9u;
        }
        renew_ack_in(IP_SERVER, 3600u, (i < 4u) ? (embed_u8)EMBED_SIZEOF(g_auth) : ((i == 4u) ? 27u : 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_INIT, IDEMIP_DHCP4_IO(work_a)->state);
        TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DHCP4_IO(work_a)->offered_ip);
    }
}

// A server that offered no option 145, or one that does not name HMAC-MD5, promised no nonce. Its DHCPACK binds.
void test_a_server_that_promised_no_nonce_binds_without_one(void)
{
    static const embed_u8 other[2] = {2u, 3u};
    for (embed_u8 len = 0u; len <= 2u; len = (embed_u8)(len + 2u))
    {
        Dhcp4.clear(work_a);
        renew_to_selecting(&g_cfg_renew);
        renew_offer_in(other, len);
        renew_ack_in(IP_SERVER, 3600u, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
    }
}

// The nonce is for the messages of the server that gave it. A new nonce from that server replaces it when its counter
// rose, and the DHCPACK of another server drops it.
void test_the_nonce_follows_the_server_that_gave_it(void)
{
    renew_to_bound(3600u);
    (void)force_begin(6u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "the first nonce was refused");
    build_ok(work_a);
    auth_fill(IDEMIP_DHCP4_AUTH_TYPE_NONCE, 6u, g_nonce2);
    renew_ack_in(IP_SERVER, 3600u, EMBED_SIZEOF(g_auth));
    (void)force_begin(7u, g_nonce2);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "the nonce of a replayed option was recorded");

    (void)force_begin(7u, g_nonce);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "a replayed option dropped the nonce");
    build_ok(work_a);
    auth_fill(IDEMIP_DHCP4_AUTH_TYPE_NONCE, 8u, g_nonce2);
    renew_ack_in(IP_SERVER, 3600u, EMBED_SIZEOF(g_auth));
    (void)force_begin(9u, g_nonce);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "the replaced nonce was used");
    (void)force_begin(9u, g_nonce2);
    force_feed(IDEMIP_OK, IDEMIP_DHCP4_RENEWING, "the new nonce was not recorded");
    build_ok(work_a);

    renew_ack_in(IP_SERVER2, 3600u, 0u);
    (void)force_begin(10u, g_nonce2);
    force_feed(IDEMIP_ERR, IDEMIP_DHCP4_BOUND, "the nonce of one server outlasted the lease of another");
}
#endif

#if IDEMIP_ENABLE_DHCP4_FORCERENEW && IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
// The offer of one server promised a nonce, and a rapid DHCPACK without one comes. From another server it binds,
// because that server indicated nothing. From the server of the offer it returns the client to INIT.
void test_a_rapid_ack_owes_a_nonce_only_to_the_server_that_offered(void)
{
    static const embed_u32 server[2] = {IP_SERVER2, IP_SERVER};
    static const IdemIpDhcp4State want[2] = {IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_INIT};
    static IdemIpDhcp4Cfg cfg;
    cfg = g_cfg_renew;
    cfg.rapid_commit = EMBED_TRUE;
    for (embed_word i = 0u; i < 2u; i++)
    {
        Dhcp4.clear(work_a);
        renew_to_selecting(&cfg);
        renew_offer_in(g_capable, EMBED_SIZEOF(g_capable));
        msg_begin(XID_A, IP_OFFER, (embed_u8)IDEMIP_DHCP4_ACK, g_mac_a);
        g_msg[g_msg_at++] = IDEMIP_DHCP4_OPT_RAPID_COMMIT;
        g_msg[g_msg_at++] = 0u;
        msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 3600u);
        msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, server[i]);
        msg_end();
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT(want[i], IDEMIP_DHCP4_IO(work_a)->state);
    }
}
#endif

// --- RFC 7844, the anonymity profile ------------------------------------------

// The profile takes a DUID-LL of the hardware address, and sec 4.5's IAID: the interface, then the first three octets
// of the address.
static const IdemIpDhcp4Cfg g_cfg_anon = {.chaddr = g_mac_a,
                                          .duid = g_duid,
                                          .iaid = 0x00020000u,
                                          .duid_len = EMBED_SIZEOF(g_duid),
                                          .netif = 0u,
                                          .htype = 1u,
                                          .hlen = 6u,
                                          .anonymous = EMBED_TRUE};

static IdemIpStatus anon_bind(const IdemIpDhcp4Cfg *cfg)
{
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = cfg;
    Dhcp4.bind(work_a);
    return IDEMIP_DHCP4_IO(work_a)->status;
}

// A build without the feature cannot keep the profile, so bind refuses it.
//
// RFC 7844 sec 5: "Implementers SHOULD provide a way for clients to control when the anonymity profiles are used and
// when standard behavior is preferred."
void test_bind_takes_the_anonymity_profile_with_rfc_7844_alone(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DHCP_ANONYMITY ? IDEMIP_OK : IDEMIP_ERR, anon_bind(&g_cfg_anon));
}

#if IDEMIP_ENABLE_DHCP_ANONYMITY
// Sec 3 leaves out the lease time, the rapid commit, the nonce and the name, so bind refuses each of them.
//
// RFC 7844 sec 3.5: "DHCP clients MUST use client identifiers based solely on the link-layer address that will be used
// in the underlying connection."
// RFC 7844 sec 3.8: "DHCP clients SHOULD NOT include the Client FQDN option in their DHCP requests."
// RFC 7844 sec 3.10: "DHCPv4 clients SHOULD NOT use the Vendor-Specific Information option (code 43),"
void test_the_profile_refuses_each_option_that_it_leaves_out(void)
{
    IdemIpDhcp4Cfg cfg = g_cfg_anon;
    cfg.lease_s = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
    cfg = g_cfg_anon;
    cfg.rapid_commit = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
    cfg = g_cfg_anon;
    cfg.forcerenew = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
    cfg = g_cfg_anon;
    cfg.fqdn_update = IDEMIP_DHCP4_FQDN_UPDATE_SERVER;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
    static const embed_u8 vendor_class[1] = {'c'};
    cfg = g_cfg_anon;
    cfg.vendor_class = vendor_class;
    cfg.vendor_class_len = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
}

#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
// Sec 3.5: the identifier comes from the link-layer address and from nothing else. A DUID of another type, of another
// hardware type, of another address or of another length does not bind.
void test_the_profile_takes_no_duid_but_that_of_the_hardware_address(void)
{
    static const embed_u8 place[3] = {1u, 3u, 9u};
    for (embed_word i = 0u; i < 3u; i++)
    {
        embed_u8 duid[EMBED_SIZEOF(g_duid)];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = duid, .at = g_duid, .size = EMBED_SIZEOF(g_duid));
        duid[place[i]] ^= 0x40u;
        IdemIpDhcp4Cfg cfg = g_cfg_anon;
        cfg.duid = duid;
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
    }
    IdemIpDhcp4Cfg cfg = g_cfg_anon;
    cfg.duid_len = (embed_u16)(EMBED_SIZEOF(g_duid) - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
}
#endif

// The codes of the options in the message, in their order. Returns the count.
static embed_word anon_codes(embed_u8 *codes)
{
    embed_word count = 0u;
    embed_word at = IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    while (g_out[at] != IDEMIP_DHCP4_OPT_END)
    {
        TEST_ASSERT_LESS_THAN_UINT(16u, count);
        codes[count++] = g_out[at];
        at = (embed_word)(at + (2u + (embed_word)g_out[at + 1u]));
    }
    return count;
}

// The message has the options of @p want and, with option 61, one more.
static void anon_expect(const embed_u8 *want, embed_word count, embed_u8 type)
{
    embed_u8 codes[16];
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(type, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_UINT(count + IDEMIP_ENABLE_DHCP4_CLIENT_ID, anon_codes(codes));
    for (embed_word i = 0u; i < count; i++)
    {
        TEST_ASSERT_NOT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, want[i], EMBED_NULL));
    }
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    TEST_ASSERT_NOT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_CLIENT_ID, EMBED_NULL));
#endif
}

static void anon_ack(embed_u8 type)
{
    msg_begin(XID_A, IP_OFFER, type, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 3600u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
}

static void anon_to_bound(void)
{
    static const embed_u8 discover[] = {IDEMIP_DHCP4_OPT_MSG_TYPE, IDEMIP_DHCP4_OPT_PARAM_LIST};
    static const embed_u8 request[] = {IDEMIP_DHCP4_OPT_MSG_TYPE, IDEMIP_DHCP4_OPT_PARAM_LIST,
                                       IDEMIP_DHCP4_OPT_SERVER_ID, IDEMIP_DHCP4_OPT_REQUESTED_IP};
    Dhcp4.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, anon_bind(&g_cfg_anon));
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 1000u, 0u);
    anon_expect(discover, EMBED_SIZEOF(discover), (embed_u8)IDEMIP_DHCP4_DISCOVER);
    anon_ack((embed_u8)IDEMIP_DHCP4_OFFER);
    anon_expect(request, EMBED_SIZEOF(request), (embed_u8)IDEMIP_DHCP4_REQUEST);
    anon_ack((embed_u8)IDEMIP_DHCP4_ACK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_BOUND, IDEMIP_DHCP4_IO(work_a)->state);
}

// Sec 3 lists the options of each message, and none has another.
//
// RFC 7844 sec 3: "The anonymized DHCPDISCOVER messages MUST contain the Message Type option,"
// RFC 7844 sec 3: "It SHOULD NOT contain any other option."
// RFC 7844 sec 3: "The anonymized DHCPREQUEST messages MUST contain the Message Type option,"
// RFC 7844 sec 3: "it MUST contain the corresponding Server Identifier option and the Requested IP address option."
// RFC 7844 sec 3: "The anonymized DHCPDECLINE messages MUST contain the Message Type option, the Server Identifier
// option, and the Requested IP address option;"
// RFC 7844 sec 3: "The anonymized DHCPRELEASE messages MUST contain the Message Type option and the Server Identifier
// option,"
// RFC 7844 sec 3: "The anonymized DHCPINFORM messages MUST contain the Message Type option,"
// RFC 7844 sec 3: "Header fields and option values SHOULD be set in accordance with the DHCP specification, but some
// header fields and option values SHOULD be constructed per the following guidelines."
// RFC 7844 sec 3.1: "SHOULD limit the subset of options sent in messages to the subset listed in the remaining
// subsections."
// RFC 7844 sec 3.3: "clients SHOULD NOT use the Requested IP address option in DHCPDISCOVER messages."
// RFC 7844 sec 3.3: "They MUST use the option when mandated by DHCP"
void test_each_anonymous_message_has_the_options_of_sec_3_alone(void)
{
    static const embed_u8 decline[] = {IDEMIP_DHCP4_OPT_MSG_TYPE, IDEMIP_DHCP4_OPT_SERVER_ID,
                                       IDEMIP_DHCP4_OPT_REQUESTED_IP};
    static const embed_u8 release[] = {IDEMIP_DHCP4_OPT_MSG_TYPE, IDEMIP_DHCP4_OPT_SERVER_ID};
    static const embed_u8 inform[] = {IDEMIP_DHCP4_OPT_MSG_TYPE, IDEMIP_DHCP4_OPT_PARAM_LIST};
    anon_to_bound();
    Dhcp4.decline(work_a);
    anon_expect(decline, EMBED_SIZEOF(decline), (embed_u8)IDEMIP_DHCP4_DECLINE);
    anon_to_bound();
    Dhcp4.release(work_a);
    anon_expect(release, EMBED_SIZEOF(release), (embed_u8)IDEMIP_DHCP4_RELEASE);

    Dhcp4.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, anon_bind(&g_cfg_anon));
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    Dhcp4.inform(work_a);
    anon_expect(inform, EMBED_SIZEOF(inform), (embed_u8)IDEMIP_DHCP4_INFORM);
}

// Sec 3.1 and sec 3.6: the options and the requested codes each come in every order. RFC 3442 still has code 121 before
// code 3, and the list is the shortest one that gives a usable interface.
//
// RFC 7844 sec 3.1: "SHOULD randomize the ordering of options before sending any DHCPv4 message."
// RFC 7844 sec 3.6: "The client intending to protect its privacy SHOULD only request a minimal number of options in the
// PRL and SHOULD also randomly shuffle the ordering of option codes in the PRL."
void test_the_anonymous_options_come_in_every_order(void)
{
    embed_u8 first[256] = {0u};
    embed_u8 asked[256] = {0u};
    for (embed_u32 i = 0u; i < 400u; i++)
    {
        embed_u8 codes[16] = {0u};
        embed_u8 count = 0u;
        Dhcp4.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, anon_bind(&g_cfg_anon));
        start_at(work_a, 0u, i * 0x9E3779B9u);
        tick_at(work_a, 10000u, 0u);
        build_ok(work_a);
        TEST_ASSERT_GREATER_THAN_UINT(0u, anon_codes(codes));
        first[codes[0]] = 1u;
        const embed_u8 *const list = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, &count);
        TEST_ASSERT_EQUAL_UINT8(4u, count);
        asked[list[0]] = 1u;
        embed_u8 place[256] = {0u};
        for (embed_u8 k = 0u; k < count; k++)
        {
            place[list[k]] = (embed_u8)(k + 1u);
        }
        TEST_ASSERT_TRUE(place[IDEMIP_DHCP4_OPT_SUBNET_MASK] != 0u && place[IDEMIP_DHCP4_OPT_DNS_SERVER] != 0u);
        TEST_ASSERT_TRUE(place[IDEMIP_DHCP4_OPT_ROUTES] != 0u);
        TEST_ASSERT_LESS_THAN_UINT8(place[IDEMIP_DHCP4_OPT_ROUTER], place[IDEMIP_DHCP4_OPT_ROUTES]);
    }
    TEST_ASSERT_EQUAL_UINT8(1u, first[IDEMIP_DHCP4_OPT_MSG_TYPE]);
    TEST_ASSERT_EQUAL_UINT8(1u, first[IDEMIP_DHCP4_OPT_PARAM_LIST]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ENABLE_DHCP4_CLIENT_ID, first[IDEMIP_DHCP4_OPT_CLIENT_ID]);
    TEST_ASSERT_EQUAL_UINT8(1u, asked[IDEMIP_DHCP4_OPT_SUBNET_MASK]);
    TEST_ASSERT_EQUAL_UINT8(1u, asked[IDEMIP_DHCP4_OPT_ROUTES]);
    TEST_ASSERT_EQUAL_UINT8(1u, asked[IDEMIP_DHCP4_OPT_DNS_SERVER]);
    TEST_ASSERT_EQUAL_UINT8(0u, asked[IDEMIP_DHCP4_OPT_ROUTER]);
}

// Sec 3.3: an address of an earlier network shows where the client was, so start refuses to ask for one.
void test_the_profile_asks_for_no_earlier_address(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, anon_bind(&g_cfg_anon));
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    start_at(work_a, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = 0u;
    start_at(work_a, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
}
#endif

// The options that RFC 2131 Table 5 has a rule for, and the fields that are the same in each message.
static void table_5(embed_u8 type, const char *codes)
{
    static const embed_u8 rules[] = {IDEMIP_DHCP4_OPT_REQUESTED_IP, IDEMIP_DHCP4_OPT_LEASE_TIME,
                                     IDEMIP_DHCP4_OPT_SERVER_ID,    IDEMIP_DHCP4_OPT_PARAM_LIST,
                                     IDEMIP_DHCP4_OPT_MESSAGE,      IDEMIP_DHCP4_OPT_MAX_MSG_SIZE};
    unsigned count = 0u;
    unsigned seen = 0u;
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(type, IDEMIP_DHCP4_IO(work_a)->msg_type);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP4_OP_BOOTREQUEST, g_out[IDEMIP_DHCP4_MSG_OFF_OP]);
    TEST_ASSERT_EQUAL_HEX32(XID_A, get32(g_out + IDEMIP_DHCP4_MSG_OFF_XID));
    if (type == (embed_u8)IDEMIP_DHCP4_DECLINE || type == (embed_u8)IDEMIP_DHCP4_RELEASE)
    {
        TEST_ASSERT_EQUAL_HEX16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_SECS));
    }
    TEST_ASSERT_EQUAL_HEX16(0u, get16(g_out + IDEMIP_DHCP4_MSG_OFF_FLAGS) & (embed_u16)~IDEMIP_DHCP4_FLAG_BROADCAST);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_mac_a, g_out + IDEMIP_DHCP4_MSG_OFF_CHADDR, 6);
    for (embed_word i = 0u; i < EMBED_SIZEOF(rules); i++)
    {
        const embed_bool there =
            (embed_bool)(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, rules[i], EMBED_NULL) != EMBED_NULL);
        TEST_ASSERT_EQUAL_INT_MESSAGE(codes[i] == 'x', there, "the option");
        count += there ? 1u : 0u;
    }
    // The table leaves no other option to a DHCPDECLINE and a DHCPRELEASE, and the client has none for the others.
    for (embed_word at = IDEMIP_DHCP4_MSG_OFF_OPTIONS; g_out[at] != IDEMIP_DHCP4_OPT_END;
         at = (embed_word)(at + (2u + (embed_word)g_out[at + 1u])))
    {
        seen++;
    }
    TEST_ASSERT_EQUAL_UINT(count + 1u + IDEMIP_ENABLE_DHCP4_CLIENT_ID, seen);
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    check_client_id(IAID_A);
#endif
}

// Each column of codes is an option of the table: the address, the lease time, the server, the list, the message, the
// size.
//
// RFC 2131 sec 2: "The 'client identifier' chosen by a DHCP client MUST be unique to that client within the subnet to
// which the client is attached."
// RFC 2131 sec 2: "it MUST use that same identifier in all subsequent messages"
// RFC 2131 sec 2: "They MUST be set to zero by clients and ignored by servers and relay agents."
// RFC 2131 sec 2: "MBZ: MUST BE ZERO (reserved for future use)"
// RFC 2131 sec 3.1: "The client broadcasts a DHCPREQUEST message that MUST include the 'server identifier' option to
// indicate which server it has selected"
// RFC 2131 sec 3.1: "the DHCPREQUEST message MUST use the same value in the DHCP message header's 'secs' field and be
// sent to the same IP broadcast address as the original DHCPDISCOVER message."
// RFC 2131 sec 3.1: "it MUST use the same 'client identifier' in the DHCPRELEASE message."
// RFC 2131 sec 3.2: "the client MUST use the same 'client identifier' in the DHCPREQUEST message."
// RFC 2131 sec 3.5: "If the client includes a list of parameters in a DHCPDISCOVER message, it MUST include that list
// in any subsequent DHCPREQUEST messages."
// RFC 2131 sec 3.5: "The client SHOULD include the 'maximum DHCP message size' option to let the server know how large
// the server may make its DHCP messages"
// RFC 2131 sec 4.2: "the client MUST use the same 'client identifier' in all subsequent messages"
// RFC 2131 sec 4.4.1: "The client MUST include its hardware address in the 'chaddr' field, if necessary for delivery of
// DHCP reply messages."
// RFC 2131 sec 4.4.1: "it MUST include that list in all subsequent messages."
// RFC 2131 sec 4.4.1: "Requested IP address MAY MUST (in MUST"
// RFC 2131 sec 4.4.1: "MUST NOT INIT-REBOOT) MUST NOT (INFORM) MUST NOT (in (DHCPRELEASE)"
// RFC 2131 sec 4.4.1: "IP address lease time MAY MAY MUST NOT (DISCOVER) MUST NOT (INFORM)"
// RFC 2131 sec 4.4.1: "Server identifier MUST NOT MUST (after MUST SELECTING) MUST NOT (after"
// RFC 2131 sec 4.4.1: "Parameter request list MAY MAY MUST NOT"
// RFC 2131 sec 4.4.1: "Maximum message size MAY MAY MUST NOT"
// RFC 2131 sec 4.4.1: "Message SHOULD NOT SHOULD NOT SHOULD"
// RFC 2131 sec 4.4.1: "Site-specific MAY MAY MUST NOT All others MAY MAY MUST NOT"
// RFC 2131 sec 4.4.2, sec 4.4.5: "MUST NOT include a 'server identifier' in the DHCPREQUEST message."
void test_each_message_keeps_to_table_5(void)
{
    embed_u8 list[16];
    embed_u8 len = 0u;
    embed_u8 again = 0u;
    bind_ok(work_a, &g_cfg_a);
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 1000u, 0u);
    table_5((embed_u8)IDEMIP_DHCP4_DISCOVER, ".x.x.x");
    const embed_u8 *const asked = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, &len);
    TEST_ASSERT_LESS_OR_EQUAL_UINT8(EMBED_SIZEOF(list), len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = list, .src = asked, .bytes = len);
    offer_in(work_a, 7200u);
    table_5((embed_u8)IDEMIP_DHCP4_REQUEST, "xxxx.x");
    // RFC 2131 sec 3.5 and sec 4.4.1: the list of the DHCPDISCOVER is that of the DHCPREQUEST too.
    const embed_u8 *const same = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_PARAM_LIST, &again);
    TEST_ASSERT_EQUAL_UINT8(len, again);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(list, same, len);

    Dhcp4.clear(work_a);
    to_bound(work_a, 7200u);
    tick_at(work_a, 3601000u, 0u);
    table_5((embed_u8)IDEMIP_DHCP4_REQUEST, ".x.x.x");
    tick_at(work_a, 6301000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP4_REBINDING, IDEMIP_DHCP4_IO(work_a)->state);
    table_5((embed_u8)IDEMIP_DHCP4_REQUEST, ".x.x.x");
    Dhcp4.release(work_a);
    table_5((embed_u8)IDEMIP_DHCP4_RELEASE, "..x.x.");

    Dhcp4.clear(work_a);
    to_bound(work_a, 7200u);
    Dhcp4.decline(work_a);
    table_5((embed_u8)IDEMIP_DHCP4_DECLINE, "x.x.x.");

    Dhcp4.clear(work_a);
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    start_at(work_a, 0u, 0u);
    tick_at(work_a, 0u, 0u);
    table_5((embed_u8)IDEMIP_DHCP4_REQUEST, "xx.x.x");

    Dhcp4.clear(work_a);
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
    IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
    Dhcp4.inform(work_a);
    table_5((embed_u8)IDEMIP_DHCP4_INFORM, "...x.x");
}

// --- the vendor class identifier, RFC 2132 sec 9.13 ---------------------------

static const embed_u8 g_class[] = {'a', 'c', 'm', 'e'};

static IdemIpStatus class_bind(const embed_u8 *vendor_class, embed_u8 len)
{
    static IdemIpDhcp4Cfg cfg;
    cfg = g_cfg_a;
    cfg.vendor_class = vendor_class;
    cfg.vendor_class_len = len;
    Dhcp4.clear(work_a);
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &cfg;
    Dhcp4.bind(work_a);
    return IDEMIP_DHCP4_IO(work_a)->status;
}

// A build without the feature cannot send the option, so bind refuses it. A length of zero asks for none.
void test_bind_takes_a_vendor_class_with_the_feature_alone(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DHCP4_VENDOR_CLASS ? IDEMIP_OK : IDEMIP_ERR,
                          class_bind(g_class, EMBED_SIZEOF(g_class)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, class_bind(EMBED_NULL, 0u));
}

#if IDEMIP_ENABLE_DHCP4_VENDOR_CLASS

static void class_expect(embed_u8 type, const embed_u8 *want, embed_u8 len)
{
    embed_u8 n = 0u;
    build_ok(work_a);
    TEST_ASSERT_EQUAL_UINT8(type, IDEMIP_DHCP4_IO(work_a)->msg_type);
    const embed_u8 *const found = opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_VENDOR_CLASS, &n);
    if (want == EMBED_NULL)
    {
        TEST_ASSERT_NULL(found);
        return;
    }
    TEST_ASSERT_NOT_NULL(found);
    TEST_ASSERT_EQUAL_UINT8(len, n);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, found, len);
    TEST_ASSERT_NOT_NULL(opt_find(g_out, IDEMIP_DHCP4_IO(work_a)->len, IDEMIP_DHCP4_OPT_MSG_TYPE, EMBED_NULL));
}

static void class_answer(embed_u8 type)
{
    msg_begin(XID_A, IP_OFFER, type, g_mac_a);
    msg_opt32(IDEMIP_DHCP4_OPT_LEASE_TIME, 3600u);
    msg_opt32(IDEMIP_DHCP4_OPT_SERVER_ID, IP_SERVER);
    msg_end();
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(work_a)->status);
}

// RFC 2131 Table 5 has the option in a DHCPDISCOVER, a DHCPREQUEST and a DHCPINFORM, and "MUST NOT" in a DHCPDECLINE
// and a DHCPRELEASE.
//
// RFC 2131 sec 4.2: "The client implementation of DHCP SHOULD provide a mechanism for the user to select directly the
// 'vendor class identifier' values."
// RFC 2131 sec 4.4.1: "Vendor class identifier MAY MAY MUST NOT"
void test_the_vendor_class_goes_in_each_message_that_asks(void)
{
    static const embed_u8 ends[2] = {(embed_u8)IDEMIP_DHCP4_DECLINE, (embed_u8)IDEMIP_DHCP4_RELEASE};
    static embed_u8 wide[100];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = wide, .val = 'w', .bytes = EMBED_SIZEOF(wide));
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u8 *const want = (i == 0u) ? g_class : wide;
        const embed_u8 len = (embed_u8)((i == 0u) ? EMBED_SIZEOF(g_class) : EMBED_SIZEOF(wide));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, class_bind(want, len));
        start_at(work_a, 0u, 0u);
        tick_at(work_a, 1000u, 0u);
        class_expect((embed_u8)IDEMIP_DHCP4_DISCOVER, want, len);
        class_answer((embed_u8)IDEMIP_DHCP4_OFFER);
        class_expect((embed_u8)IDEMIP_DHCP4_REQUEST, want, len);
        class_answer((embed_u8)IDEMIP_DHCP4_ACK);
        if (i == 0u)
        {
            Dhcp4.decline(work_a);
        }
        else
        {
            Dhcp4.release(work_a);
        }
        class_expect(ends[i], EMBED_NULL, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, class_bind(want, len));
        IDEMIP_DHCP4_IO(work_a)->start_args.xid = XID_A;
        IDEMIP_DHCP4_IO(work_a)->offered_ip = IP_OFFER;
        Dhcp4.inform(work_a);
        class_expect((embed_u8)IDEMIP_DHCP4_INFORM, want, len);
    }
}

// A length with no octets, and a message that is longer than the client sends.
void test_bind_refuses_an_unusable_vendor_class(void)
{
    static const embed_u8 wide[255] = {'w'};
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, class_bind(EMBED_NULL, 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, class_bind(wide, EMBED_SIZEOF(wide)));
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    static const embed_u8 duid[IDEMIP_DHCP4_DUID_MAX] = {0x00, 0x04};
    static IdemIpDhcp4Cfg cfg;
    cfg = g_cfg_a;
    cfg.duid = duid;
    cfg.duid_len = (embed_u16)EMBED_SIZEOF(duid);
    cfg.vendor_class = wide;
    cfg.vendor_class_len = EMBED_SIZEOF(wide);
    IDEMIP_DHCP4_IO(work_a)->bind_args.cfg = &cfg;
    Dhcp4.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP4_IO(work_a)->status);
#endif
}

#endif
