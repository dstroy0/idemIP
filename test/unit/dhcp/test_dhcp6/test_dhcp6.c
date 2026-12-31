// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for dhcp6, modeled on test_phy. It tests the CONTRACT, not the protocol:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two clients share not one byte
//   4. a canary past IDEMIP_DHCP6_BORROW proves nothing wrote outside the map
//   5. the published offsets are ordered, aligned, non-overlapping and inside the borrow
//   6. clear leaves every region zeroed, and an unbound borrow is refused
//
// The behavior half below drives the RFC 9915 exchanges. RFC 9915 prints no byte-level example
// message anywhere, so there is no capture to replay: the vectors here are the field layouts of
// sec 8 Figure 2 and sec 21 Figures 12 through 25, the sec 7.6 Table 1 timeouts, the sec 21.13
// Table 3 status codes, and the properties sec 15, sec 16 and sec 18.2 state in prose.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/dhcp/dhcp6.h"

#include "src/ip/ipv6_defines.h"
#include "src/md5.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"

#include <unity.h>

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_DHCP6_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_DHCP6_BORROW + 16))
static embed_u8 *work_b;
#define PROBE_BYTES ((embed_word)(IDEMIP_DHCP6_BORROW))
static embed_u8 *probe;

// A DUID-LL (RFC 9915 sec 11.4): the 2-octet type 3, a 2-octet hardware type, then a link-layer
// address.
static const embed_u8 g_duid_a[10] = {0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0A};
static const embed_u8 g_duid_b[10] = {0x00, 0x03, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x0B};

static const IdemIpDhcp6Cfg g_cfg_a = {.duid = g_duid_a,
                                       .iaid = 0x0A0A0A0Au,
                                       .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a),
                                       .netif = 0u,
                                       .stateless = EMBED_FALSE,
                                       .rapid_commit = EMBED_FALSE};
static const IdemIpDhcp6Cfg g_cfg_b = {.duid = g_duid_b,
                                       .iaid = 0x0B0B0B0Bu,
                                       .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_b),
                                       .netif = 1u,
                                       .stateless = EMBED_TRUE,
                                       .rapid_commit = EMBED_TRUE};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_DHCP6_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_DHCP6_BORROW));
    Dhcp6.clear(w);
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_DHCP6_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_DHCP6_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_dhcp6);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_dhcp6);
    idemip_test_borrow(&probe, PROBE_BYTES, idemip_owner_dhcp6);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

static void bind_ok(embed_u8 *w, const IdemIpDhcp6Cfg *cfg)
{
    IDEMIP_DHCP6_IO(w)->bind_args.cfg = cfg;
    Dhcp6.bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(w)->status);
}

// --- the borrow --------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    Dhcp6.clear(EMBED_NULL);
    Dhcp6.bind(EMBED_NULL);
    Dhcp6.start(EMBED_NULL);
    Dhcp6.stop(EMBED_NULL);
    Dhcp6.input(EMBED_NULL);
    Dhcp6.build(EMBED_NULL);
    Dhcp6.tick(EMBED_NULL);
    Dhcp6.confirm(EMBED_NULL);
    Dhcp6.release(EMBED_NULL);
    Dhcp6.decline(EMBED_NULL);
    TEST_PASS();
}

// Three regions, so the map has to be ordered and non-overlapping as well as inside the borrow.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DHCP6_OFF_IO);
    TEST_ASSERT_TRUE(IDEMIP_DHCP6_OFF_IO + EMBED_SIZEOF(Dhcp6Io) <= IDEMIP_DHCP6_OFF_CTX);
    TEST_ASSERT_TRUE(IDEMIP_DHCP6_OFF_CTX < IDEMIP_DHCP6_OFF_SERVER_DUID);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_DHCP6_BORROW,
                           (embed_word)IDEMIP_DHCP6_OFF_SERVER_DUID + IDEMIP_DHCP6_SERVER_DUID_BYTES);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DHCP6_OFF_CTX % IDEMIP_ALIGN);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DHCP6_OFF_SERVER_DUID % IDEMIP_ALIGN);
}

// RFC 9915 sec 11.1 bounds a DUID at 128 octets behind its 2-octet type code, so the region carries a
// whole one.
void test_the_duid_region_holds_the_longest_duid(void)
{
    TEST_ASSERT_TRUE(IDEMIP_DHCP6_SERVER_DUID_BYTES >= IDEMIP_DHCP6_DUID_MAX);
    TEST_ASSERT_TRUE(IDEMIP_DHCP6_DUID_MAX >= 130u);
}

void test_the_io_macro_lands_on_the_published_offset(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_DHCP6_OFF_IO, IDEMIP_DHCP6_IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_DHCP6_OFF_IO, IDEMIP_DHCP6_IO(work_b));
}

// clear zeroes the whole borrow, the DUID region included, so a client restarts from IDLE.
void test_clear_zeroes_the_regions(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xA5, .bytes = IDEMIP_DHCP6_BORROW);
    Dhcp6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);

    // The mark that clear leaves is the last word of the context, and each other octet is zero.
    embed_u32 marked = 0u;
    for (embed_word i = IDEMIP_DHCP6_OFF_CTX; i < IDEMIP_DHCP6_BORROW; i++)
    {
        marked += (work_a[i] != 0u) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(EMBED_SIZEOF(embed_u32), marked, "clear left an octet set");
    TEST_ASSERT_NULL(IDEMIP_DHCP6_IO(work_a)->bind_args.cfg);
    TEST_ASSERT_NULL(IDEMIP_DHCP6_IO(work_a)->input_args.msg);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP6_IO(work_a)->xid);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP6_IO(work_a)->len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state);
    for (embed_word i = 0; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->dst[i]);
    }
}

void test_clear_touches_one_borrow_only(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xA5, .bytes = IDEMIP_DHCP6_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b, .val = 0xA5, .bytes = IDEMIP_DHCP6_BORROW);
    Dhcp6.clear(work_a);

    for (embed_word i = 0; i < IDEMIP_DHCP6_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xA5u, work_b[i], "clearing one borrow wrote into the other");
    }
}

// The borrow IS the interface, so two clients share no byte at all.
void test_two_borrows_share_no_byte(void)
{
    IDEMIP_DHCP6_IO(work_a)->bind_args.cfg = &g_cfg_a;
    IDEMIP_DHCP6_IO(work_b)->bind_args.cfg = &g_cfg_b;
    IDEMIP_DHCP6_IO(work_a)->start_args.xid = 0x00ABCDEFu;
    IDEMIP_DHCP6_IO(work_b)->start_args.xid = 0x00123456u;

    TEST_ASSERT_EQUAL_PTR(&g_cfg_a, IDEMIP_DHCP6_IO(work_a)->bind_args.cfg);
    TEST_ASSERT_EQUAL_HEX32(0x00ABCDEFu, IDEMIP_DHCP6_IO(work_a)->start_args.xid);
    TEST_ASSERT_EQUAL_PTR(&g_cfg_b, IDEMIP_DHCP6_IO(work_b)->bind_args.cfg);
    TEST_ASSERT_EQUAL_HEX32(0x00123456u, IDEMIP_DHCP6_IO(work_b)->start_args.xid);

    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.bind(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);

    // Each machine reports its own IAID, from its own configuration.
    TEST_ASSERT_EQUAL_HEX32(0x0A0A0A0Au, IDEMIP_DHCP6_IO(work_a)->iaid);
    TEST_ASSERT_EQUAL_HEX32(0x0B0B0B0Bu, IDEMIP_DHCP6_IO(work_b)->iaid);
    TEST_ASSERT_EQUAL_HEX32(0x00ABCDEFu, IDEMIP_DHCP6_IO(work_a)->start_args.xid);
}

void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    bind_ok(work_a, &g_cfg_a);

    IDEMIP_DHCP6_IO(work_b)->bind_args.cfg = EMBED_NULL;
    Dhcp6.bind(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_b)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0x0A0A0A0Au, IDEMIP_DHCP6_IO(work_a)->iaid);

    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
}

void test_unbound_borrow_refuses_work(void)
{
    Dhcp6.start(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.release(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.decline(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}

void test_clear_does_not_bind(void)
{
    Dhcp6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}

// --- bind --------------------------------------------------------------------

void test_bind_refuses_null_cfg(void)
{
    IDEMIP_DHCP6_IO(work_a)->bind_args.cfg = EMBED_NULL;
    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}

// RFC 9915 sec 11.1: "The length of the DUID (not including the type code) is at least 1 octet and at
// most 128 octets", so a DUID under three octets or past IDEMIP_DHCP6_DUID_MAX is outside it.
void test_bind_refuses_an_unusable_cfg(void)
{
    IdemIpDhcp6Cfg bad = g_cfg_a;
    IDEMIP_DHCP6_IO(work_a)->bind_args.cfg = &bad;

    bad.duid = EMBED_NULL;
    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status, "a cfg with no DUID was accepted");

    bad = g_cfg_a;
    bad.duid_len = 2u;
    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                  "a DUID of type code alone was accepted");

    bad = g_cfg_a;
    bad.duid_len = (embed_u16)(IDEMIP_DHCP6_DUID_MAX + 1u);
    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status, "a DUID past the maximum was accepted");

    bad = g_cfg_a;
    bad.netif = (embed_u8)IDEMIP_NETIF_COUNT;
    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                  "an interface index past the count was accepted");
}

void test_bind_accepts_a_complete_cfg(void)
{
    bind_ok(work_a, &g_cfg_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(0x0A0A0A0Au, IDEMIP_DHCP6_IO(work_a)->iaid);
}

// --- the wire constants ------------------------------------------------------

// RFC 9915 sec 7.3 prints the numeric encoding of each message type.
void test_the_message_types_are_as_the_rfc_prints_them(void)
{
    TEST_ASSERT_EQUAL_INT(1, IDEMIP_DHCP6_SOLICIT);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_DHCP6_ADVERTISE);
    TEST_ASSERT_EQUAL_INT(3, IDEMIP_DHCP6_REQUEST);
    TEST_ASSERT_EQUAL_INT(4, IDEMIP_DHCP6_CONFIRM);
    TEST_ASSERT_EQUAL_INT(5, IDEMIP_DHCP6_RENEW);
    TEST_ASSERT_EQUAL_INT(6, IDEMIP_DHCP6_REBIND);
    TEST_ASSERT_EQUAL_INT(7, IDEMIP_DHCP6_REPLY);
    TEST_ASSERT_EQUAL_INT(8, IDEMIP_DHCP6_RELEASE);
    TEST_ASSERT_EQUAL_INT(9, IDEMIP_DHCP6_DECLINE);
    TEST_ASSERT_EQUAL_INT(10, IDEMIP_DHCP6_RECONFIGURE);
    TEST_ASSERT_EQUAL_INT(11, IDEMIP_DHCP6_INFORMATION_REQUEST);
    TEST_ASSERT_EQUAL_INT(12, IDEMIP_DHCP6_RELAY_FORW);
    TEST_ASSERT_EQUAL_INT(13, IDEMIP_DHCP6_RELAY_REPL);
}

// RFC 9915 sec 7.2 the ports, sec 7.1 the multicast address, sec 21.13 Table 3 the status codes, and
// sec 8 the three-octet transaction-id.
void test_the_constants_are_as_the_rfc_prints_them(void)
{
    TEST_ASSERT_EQUAL_UINT(546u, IDEMIP_DHCP6_PORT_CLIENT);
    TEST_ASSERT_EQUAL_UINT(547u, IDEMIP_DHCP6_PORT_SERVER);
    TEST_ASSERT_EQUAL_HEX32(0x00FFFFFFu, IDEMIP_DHCP6_XID_MASK);
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_DHCP6_FIXED_LEN);
    TEST_ASSERT_EQUAL_INT(0, IDEMIP_DHCP6_STATUS_SUCCESS);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_DHCP6_STATUS_NO_ADDRS_AVAIL);
    TEST_ASSERT_EQUAL_INT(4, IDEMIP_DHCP6_STATUS_NOT_ON_LINK);

    static const embed_u8 all_agents[IDEMIP_IP6_ADDR_LEN] = IDEMIP_DHCP6_ALL_RELAY_AGENTS_AND_SERVERS;
    TEST_ASSERT_EQUAL_HEX8(0xffu, all_agents[0]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, all_agents[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, all_agents[13]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, all_agents[15]);
}

// =============================================================================
// The behavior half: the RFC 9915 exchanges
// =============================================================================

static embed_u8 g_msg[512];
static embed_word g_msg_len;
static embed_u8 g_out[512];
static embed_word g_out_len;

// RFC 3849 sec 4 sets 2001:db8::/32 aside for documentation, so the leases here are inside it.
static const embed_u8 g_src[IDEMIP_IP6_ADDR_LEN] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_lease[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a};
static const embed_u8 g_lease2[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b};
static const embed_u8 g_sduid[8] = {0x00, 0x03, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd};
static const embed_u8 g_sduid2[8] = {0x00, 0x03, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44};

// A stateful client that asks for the sec 21.14 two-message exchange.
static const IdemIpDhcp6Cfg g_cfg_rc = {.duid = g_duid_a,
                                        .iaid = 0x0A0A0A0Au,
                                        .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a),
                                        .netif = 0u,
                                        .stateless = EMBED_FALSE,
                                        .rapid_commit = EMBED_TRUE};

static void put16(embed_u8 *p, embed_u16 v)
{
    p[0] = (embed_u8)(v >> 8);
    p[1] = (embed_u8)(v & 0xFFu);
}

static void put32(embed_u8 *p, embed_u32 v)
{
    p[0] = (embed_u8)(v >> 24);
    p[1] = (embed_u8)((v >> 16) & 0xFFu);
    p[2] = (embed_u8)((v >> 8) & 0xFFu);
    p[3] = (embed_u8)(v & 0xFFu);
}

static embed_u16 rd16(const embed_u8 *p)
{
    return (embed_u16)(((embed_u16)p[0] << 8) | (embed_u16)p[1]);
}

// The octets of the option at @p opt, with its header.
static embed_word opt_span(const embed_u8 *opt)
{
    return (embed_word)(IDEMIP_DHCP6_OPT_HDR_LEN + rd16(opt + 2u));
}

static embed_u32 rd32(const embed_u8 *p)
{
    return ((embed_u32)p[0] << 24) | ((embed_u32)p[1] << 16) | ((embed_u32)p[2] << 8) | (embed_u32)p[3];
}

// RFC 9915 sec 8, Figure 2: msg-type then the 3-octet transaction-id.
static void msg_begin(embed_u8 type, embed_u32 xid)
{
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    g_msg[IDEMIP_DHCP6_MSG_OFF_TYPE] = type;
    g_msg[IDEMIP_DHCP6_MSG_OFF_XID] = (embed_u8)(xid >> 16);
    g_msg[IDEMIP_DHCP6_MSG_OFF_XID + 1u] = (embed_u8)(xid >> 8);
    g_msg[IDEMIP_DHCP6_MSG_OFF_XID + 2u] = (embed_u8)xid;
    g_msg_len = IDEMIP_DHCP6_FIXED_LEN;
}

// RFC 9915 sec 21.1, Figure 12: option-code, option-len, then option-len octets.
static embed_u8 *msg_opt(embed_u16 code, embed_u16 len)
{
    put16(g_msg + g_msg_len, code);
    put16(g_msg + g_msg_len + 2u, len);
    embed_u8 *d = g_msg + g_msg_len + IDEMIP_DHCP6_OPT_HDR_LEN;
    g_msg_len += IDEMIP_DHCP6_OPT_HDR_LEN;
    g_msg_len += len;
    return d;
}

static void msg_clientid(const IdemIpDhcp6Cfg *cfg)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_CLIENTID, cfg->duid_len), .at = cfg->duid,
               .size = cfg->duid_len);
}

static void msg_serverid(const embed_u8 *duid, embed_u16 len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_SERVERID, len), .at = duid, .size = len);
}

static void msg_pref(embed_u8 value)
{
    msg_opt(IDEMIP_DHCP6_OPT_PREFERENCE, IDEMIP_DHCP6_PREFERENCE_LEN)[0] = value;
}

static void msg_status(embed_u16 code)
{
    put16(msg_opt(IDEMIP_DHCP6_OPT_STATUS_CODE, IDEMIP_DHCP6_STATUS_LEN), code);
}

// RFC 9915 sec 21.4, Figure 15, with the sec 21.6 Figure 17 IA Address inside it when @p addr is
// given, and an optional IA_NA-options Status Code when @p status is not Success.
typedef struct
{
    embed_u32 iaid;
    embed_u32 t1;
    embed_u32 t2;
    const embed_u8 *addr;
    embed_u32 preferred;
    embed_u32 valid;
    int with_status;
    embed_u16 status;
} MsgIaNaArgs;

static void msg_ia_na_ctx(const MsgIaNaArgs *args)
{
    embed_u16 body = IDEMIP_DHCP6_IA_NA_FIXED_LEN;
    if (args->addr != EMBED_NULL)
    {
        body = (embed_u16)(body + IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_DHCP6_IAADDR_FIXED_LEN);
    }
    if (args->with_status)
    {
        body = (embed_u16)(body + IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_DHCP6_STATUS_LEN);
    }
    embed_u8 *ia = msg_opt(IDEMIP_DHCP6_OPT_IA_NA, body);
    put32(ia, args->iaid);
    put32(ia + 4u, args->t1);
    put32(ia + 8u, args->t2);
    embed_u8 *sub = ia + IDEMIP_DHCP6_IA_NA_FIXED_LEN;
    if (args->with_status)
    {
        put16(sub, IDEMIP_DHCP6_OPT_STATUS_CODE);
        put16(sub + 2u, IDEMIP_DHCP6_STATUS_LEN);
        put16(sub + IDEMIP_DHCP6_OPT_HDR_LEN, args->status);
        sub += IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_DHCP6_STATUS_LEN;
    }
    if (args->addr != EMBED_NULL)
    {
        put16(sub, IDEMIP_DHCP6_OPT_IAADDR);
        put16(sub + 2u, IDEMIP_DHCP6_IAADDR_FIXED_LEN);
        embed_u8 *a = sub + IDEMIP_DHCP6_OPT_HDR_LEN;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = a, .at = args->addr, .size = IDEMIP_IP6_ADDR_LEN);
        put32(a + IDEMIP_IP6_ADDR_LEN, args->preferred);
        put32(a + IDEMIP_IP6_ADDR_LEN + 4u, args->valid);
    }
}

#define msg_ia_na(...) EMBED_CALL(msg_ia_na_ctx, MsgIaNaArgs, __VA_ARGS__)

static void feed(embed_u8 *w)
{
    IDEMIP_DHCP6_IO(w)->input_args.msg = g_msg;
    IDEMIP_DHCP6_IO(w)->input_args.len = g_msg_len;
    IDEMIP_DHCP6_IO(w)->input_args.src = g_src;
    Dhcp6.input(w);
}

static void tick(embed_u8 *w, embed_u32 now_ms, embed_u32 rand)
{
    IDEMIP_DHCP6_IO(w)->tick_args.now_ms = now_ms;
    IDEMIP_DHCP6_IO(w)->tick_args.rand = rand;
    Dhcp6.tick(w);
}

static embed_word build(embed_u8 *w)
{
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    IDEMIP_DHCP6_IO(w)->build_args.out = g_out;
    IDEMIP_DHCP6_IO(w)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp6.build(w);
    g_out_len = IDEMIP_DHCP6_IO(w)->len;
    return g_out_len;
}

// One option out of the built message, by code.
static const embed_u8 *out_opt(embed_u16 code, embed_u16 *len)
{
    embed_word at = IDEMIP_DHCP6_MSG_OFF_OPTIONS;
    while (at + IDEMIP_DHCP6_OPT_HDR_LEN <= g_out_len)
    {
        embed_u16 c = rd16(g_out + at);
        embed_u16 l = rd16(g_out + at + 2u);
        if (c == code)
        {
            *len = l;
            return g_out + at + IDEMIP_DHCP6_OPT_HDR_LEN;
        }
        at += IDEMIP_DHCP6_OPT_HDR_LEN;
        at += l;
    }
    return EMBED_NULL;
}

// bind, start with a zero delay draw, then the tick that arms the first message.
static void arm_start(embed_u8 *w, const IdemIpDhcp6Cfg *cfg, embed_u32 xid)
{
    bind_ok(w, cfg);
    IDEMIP_DHCP6_IO(w)->start_args.xid = xid;
    IDEMIP_DHCP6_IO(w)->start_args.now_ms = 0u;
    IDEMIP_DHCP6_IO(w)->start_args.rand = 0u;
    Dhcp6.start(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(w)->status);
    tick(w, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(w)->status);
}

// Does a tick at @p now move the client on? Run on a copy of the borrow, so the real one is untouched.
static int owes_at(const embed_u8 *w, embed_u32 now, embed_u32 rand)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = probe, .src = w, .bytes = IDEMIP_DHCP6_BORROW);
    tick(probe, now, rand);
    return (IDEMIP_DHCP6_IO(probe)->status == IDEMIP_OK) ? 1 : 0;
}

// The smallest clock value at which the client owes its next message, by bisection over copies.
//
// The search runs forward from the millisecond the borrow was last ticked at. A probe before that is
// a clock going backwards, which the module reads as the caller's 32-bit clock having wrapped, and it
// is meaningless besides: the past is not when the next message is owed.
static embed_u32 due_at_from(const embed_u8 *w, embed_u32 lo, embed_u32 hi, embed_u32 rand)
{
    while (lo < hi)
    {
        embed_u32 mid = lo + ((hi - lo) >> 1);
        if (owes_at(w, mid, rand))
        {
            hi = mid;
        }
        else
        {
            lo = mid + 1u;
        }
    }
    return lo;
}

// From the epoch, for a borrow whose clock has not been advanced yet.
static embed_u32 due_at(const embed_u8 *w, embed_u32 hi, embed_u32 rand)
{
    return due_at_from(w, 0u, hi, rand);
}

// The sec 15 RAND bound as this unit quantizes it: the term never passes k_max/1024 of x.
static embed_u32 rand_bound(embed_u32 x)
{
    return (embed_u32)(((embed_u64)x * IDEMIP_DHCP6_RAND_K_MAX) >> IDEMIP_DHCP6_RAND_SHIFT);
}

// The whole sec 18.2.1 to sec 18.2.10.1 run: Solicit, an Advertise of preference 255, a Request, and
// a Reply that assigns the lease at the given times.
static void solicit_to_bound(embed_u8 *w, const IdemIpDhcp6Cfg *cfg, embed_u32 t1, embed_u32 t2, embed_u32 preferred,
                             embed_u32 valid)
{
    build(w);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(cfg);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(cfg->iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(w)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(w)->state);
    tick(w, 0u, 0u);
    build(w);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(w)->xid);
    msg_clientid(cfg);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(cfg->iaid, t1, t2, g_lease, preferred, valid, 0, 0u);
    feed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(w)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(w)->state);
}

static void to_bound(embed_u8 *w, const IdemIpDhcp6Cfg *cfg, embed_u32 t1, embed_u32 t2, embed_u32 preferred,
                     embed_u32 valid)
{
    arm_start(w, cfg, 0x00ABCDEFu);
    solicit_to_bound(w, cfg, t1, t2, preferred, valid);
}

// --- the wait ------------------------------------------------------------------

static embed_u32 wait_in(embed_u8 *w, embed_u32 now)
{
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(w);
    io->tick_args.now_ms = now;
    Dhcp6.wait(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    return io->until_ms;
}

// The wait at @p now, after a check that the tick has nothing before its end, and a step at it.
static embed_u32 wait_out(embed_u8 *w, embed_u32 now)
{
    const embed_u32 until = wait_in(w, now);
    TEST_ASSERT_NOT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until);
    if (until != 0u)
    {
        tick(w, now + until - 1u, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP6_IO(w)->status, "a step was due before the end");
    }
    tick(w, now + until, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP6_IO(w)->status, "no step is due at the end of the wait");
    return now + until;
}

// The wait covers each deadline of RFC 9915: the first delay and the retransmissions (sec 15), T1, T2 and the end of
// the lease (sec 18.2.4, sec 18.2.5). A message that waits for a build is due at once.
void test_the_wait_ends_at_each_deadline(void)
{
    Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_a);
    Dhcp6.wait(EMBED_NULL);
    Dhcp6.wait(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no bind ran");
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io->until_ms);
    bind_ok(work_a, &g_cfg_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_in(work_a, 1000u));
    io->start_args = (Dhcp6StartArgs){.xid = 0x00ABCDEFu, .now_ms = 1000u, .rand = 0x155u};
    Dhcp6.start(work_a);
    TEST_ASSERT_GREATER_THAN_UINT32(0u, wait_in(work_a, 1000u));
    embed_u32 now = wait_out(work_a, 1000u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, wait_in(work_a, now), "a message waits for its build");
    TEST_ASSERT_NOT_EQUAL_UINT(0u, build(work_a));
    (void)wait_out(work_a, now);
    TEST_ASSERT_NOT_EQUAL_UINT(0u, build(work_a));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_SOLICIT, io->msg_type);

    // T1 at 500 s, T2 at 800 s and the end of the lease at 1000 s.
    Dhcp6.stop(work_a);
    to_bound(work_a, &g_cfg_a, 500u, 800u, 900u, 1000u);
    now = 0u;
    embed_bool rebound = EMBED_FALSE;
    unsigned steps = 0u;
    TEST_ASSERT_EQUAL_UINT32(500000u, wait_in(work_a, now));
    while (io->state != IDEMIP_DHCP6_SOLICITING)
    {
        TEST_ASSERT_LESS_THAN_UINT(60u, steps);
        now = wait_out(work_a, now);
        (void)build(work_a);
        rebound = (embed_bool)(rebound || io->state == IDEMIP_DHCP6_REBINDING);
        steps++;
    }
    TEST_ASSERT_TRUE(rebound);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1000000u, now, "the lease ended");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, wait_in(work_a, now), "the new exchange has no transaction-id yet");

    // sec 7.7: an infinite lease has no deadline, with a T1 and a T2 that are infinite too.
    Dhcp6.stop(work_a);
    to_bound(work_a, &g_cfg_a, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY,
             IDEMIP_DHCP6_INFINITY);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_in(work_a, 0u));

    // sec 18.2.3: a Confirm ends 10 seconds after its first message.
    Dhcp6.confirm(work_a);
    now = wait_out(work_a, 0u);
    while (io->state == IDEMIP_DHCP6_CONFIRMING)
    {
        (void)build(work_a);
        now = wait_out(work_a, now);
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP6_CNF_MAX_RD_MS, now);
}

// The lifetimes of a Reply start at the clock of the wait before it, and not at the last step, which can be long ago.
void test_the_lifetimes_start_at_the_clock_of_the_wait(void)
{
    arm_start(work_a, &g_cfg_rc, 0x00ABCDEFu);
    (void)build(work_a);
    (void)wait_in(work_a, 700u);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&g_cfg_rc);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    (void)msg_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, 0u);
    msg_ia_na(g_cfg_rc.iaid, 500u, 800u, g_lease, 900u, 1000u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(500000u, wait_in(work_a, 700u));
}

// The interface gets the address with the time that is left, and no preferred lifetime passes the valid one.
void test_the_wait_tells_the_lifetimes_that_are_left(void)
{
    static const struct
    {
        embed_u32 at_ms;
        embed_u32 valid_s;
        embed_u32 preferred_s;
    } rows[] = {{0u, 6000000u, 5000000u},        {1u, 6000000u, 4999999u},          {1000u, 5999999u, 4999999u},
                {1500u, 5999999u, 4999998u},     {1000000000u, 5000000u, 4000000u}, {4294967295u, 1705033u, 705032u},
                {4294967295u, 1705033u, 705032u}};
    const Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_a);
    to_bound(work_a, &g_cfg_a, 4000000u, 4500000u, 5000000u, 6000000u);
    for (embed_word i = 0u; i < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); i++)
    {
        (void)wait_in(work_a, rows[i].at_ms);
        TEST_ASSERT_EQUAL_UINT32(rows[i].valid_s, io->left_valid_s);
        TEST_ASSERT_EQUAL_UINT32(rows[i].preferred_s, io->left_preferred_s);
    }
    // The clock wraps here, 4294967296 milliseconds after its start. The preferred lifetime ends before the valid one.
    (void)wait_in(work_a, 705032704u);
    TEST_ASSERT_EQUAL_UINT32(1000000u, io->left_valid_s);
    TEST_ASSERT_EQUAL_UINT32(0u, io->left_preferred_s);

    Dhcp6.stop(work_a);
    (void)wait_in(work_a, 705032704u);
    TEST_ASSERT_EQUAL_UINT32(0u, io->left_valid_s);
    TEST_ASSERT_EQUAL_UINT32(0u, io->left_preferred_s);
    Dhcp6.clear(work_a);
    to_bound(work_a, &g_cfg_a, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY, 10u, IDEMIP_DHCP6_INFINITY);
    (void)wait_in(work_a, 9000u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP6_INFINITY, io->left_valid_s);
    TEST_ASSERT_EQUAL_UINT32(1u, io->left_preferred_s);
    Dhcp6.stop(work_a);
    to_bound(work_a, &g_cfg_a, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY,
             IDEMIP_DHCP6_INFINITY);
    (void)wait_in(work_a, 9000u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP6_INFINITY, io->left_preferred_s);
}

// RFC 9915 sec 14.1 limits the rate of the messages, so a message past the limit waits for its token.
void test_the_wait_of_a_message_past_the_rate_limit(void)
{
    embed_u32 until = 0u;
    unsigned i = 0u;
    while (i < 2u * IDEMIP_DHCP6_RATE_BUCKET && until == 0u)
    {
        Dhcp6.stop(work_a);
        arm_start(work_a, &g_cfg_a, i);
        i++;
        until = wait_in(work_a, 0u);
        if (until == 0u)
        {
            TEST_ASSERT_NOT_EQUAL_UINT(0u, build(work_a));
        }
    }
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, until);
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    TEST_ASSERT_EQUAL_UINT32(1u, wait_in(work_a, until - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    TEST_ASSERT_EQUAL_UINT32(0u, wait_in(work_a, until));
    TEST_ASSERT_NOT_EQUAL_UINT(0u, build(work_a));
}

// --- sec 7.6 Table 1 ---------------------------------------------------------

// The parameters as Table 1 prints them, converted to the milliseconds this unit holds.
void test_the_sec_7_6_parameters_are_as_the_rfc_prints_them(void)
{
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_SOL_MAX_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_SOL_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(3600u * 1000u, IDEMIP_DHCP6_SOL_MAX_RT_MS);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_REQ_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(30u * 1000u, IDEMIP_DHCP6_REQ_MAX_RT_MS);
    TEST_ASSERT_EQUAL_UINT32(10u, IDEMIP_DHCP6_REQ_MAX_RC);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_CNF_MAX_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_CNF_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(4u * 1000u, IDEMIP_DHCP6_CNF_MAX_RT_MS);
    TEST_ASSERT_EQUAL_UINT32(10u * 1000u, IDEMIP_DHCP6_CNF_MAX_RD_MS);
    TEST_ASSERT_EQUAL_UINT32(10u * 1000u, IDEMIP_DHCP6_REN_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(600u * 1000u, IDEMIP_DHCP6_REN_MAX_RT_MS);
    TEST_ASSERT_EQUAL_UINT32(10u * 1000u, IDEMIP_DHCP6_REB_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(600u * 1000u, IDEMIP_DHCP6_REB_MAX_RT_MS);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_INF_MAX_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_INF_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(3600u * 1000u, IDEMIP_DHCP6_INF_MAX_RT_MS);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_REL_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(4u, IDEMIP_DHCP6_REL_MAX_RC);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_DEC_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT32(4u, IDEMIP_DHCP6_DEC_MAX_RC);
    TEST_ASSERT_EQUAL_UINT32(60u * 1000u, IDEMIP_DHCP6_MAX_WAIT_TIME_MS);
    TEST_ASSERT_EQUAL_UINT32(86400u, IDEMIP_DHCP6_IRT_DEFAULT_S);
    TEST_ASSERT_EQUAL_UINT32(600u, IDEMIP_DHCP6_IRT_MINIMUM_S);
}

// sec 15: RAND is "a random number chosen with a uniform distribution between -0.1 and +0.1". The
// quantized magnitude must be strictly inside that, which is what k*10 < 1024 states.
void test_the_quantized_rand_stays_inside_the_sec_15_tenth(void)
{
    TEST_ASSERT_EQUAL_UINT32(1024u, 1u << IDEMIP_DHCP6_RAND_SHIFT);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DHCP6_RAND_K_MAX * 10u < (1u << IDEMIP_DHCP6_RAND_SHIFT),
                             "the quantized RAND magnitude leaves RFC 9915 sec 15's 0.1 bound");
    // The shift-only approximation x>>3 minus x>>7 is 0.1171875, which is outside the bound.
    TEST_ASSERT_TRUE(((1000000u >> 3u) - (1000000u >> 7u)) > ((1000000u * 10u) >> IDEMIP_DHCP6_RAND_SHIFT) * 10u);
}

// sec 21.9: elapsed-time is in hundredths of a second. The reciprocal multiply this unit uses has to
// be floor(ms/100) over every value the 2-octet field can carry.
void test_the_elapsed_time_reciprocal_is_exact_over_the_whole_field(void)
{
    embed_u32 bad = 0u;
    embed_u32 first_bad = 0u;
    for (embed_u32 elapsed = 0u; elapsed <= IDEMIP_DHCP6_ELAPSED_MAX_MS; elapsed++)
    {
        embed_u32 got = (embed_u32)(((embed_u64)elapsed * (embed_u64)IDEMIP_DHCP6_CS_RECIP) >> IDEMIP_DHCP6_CS_SHIFT);
        if (got != elapsed / 100u)
        {
            if (bad == 0u)
            {
                first_bad = elapsed;
            }
            bad++;
        }
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, bad, "the sec 21.9 reciprocal does not land on floor(elapsed/100)");
    TEST_ASSERT_EQUAL_UINT32(0u, first_bad);
}

// --- sec 18.2.1 Solicit ------------------------------------------------------

// sec 18.2.1: the Solicit carries a Client Identifier, an IA option, an Elapsed Time option and an
// Option Request option, and sec 16.2 has a server discard one that carries a Server Identifier.
//
// RFC 9915 sec 18.2.1: "The client MUST NOT include any other options in the Solicit message, except as specifically
// allowed in the definition of individual options."
// RFC 9915 sec 21.6: "The client SHOULD NOT send the IA Address option with an unspecified address (::)."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST support DHCPv6 [RFC3315] client behavior."
// RFC 8504 sec 8.1: "If an IPv6 node implements DHCP, it MUST implement the DNS options [RFC3646] as most deployments
// will expect that these options are available."
void test_the_solicit_carries_the_options_sec_18_2_1_names(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT(52u, build(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);

    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_SOLICIT, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    TEST_ASSERT_EQUAL_HEX8(0xABu, g_out[IDEMIP_DHCP6_MSG_OFF_XID]);
    TEST_ASSERT_EQUAL_HEX8(0xCDu, g_out[IDEMIP_DHCP6_MSG_OFF_XID + 1u]);
    TEST_ASSERT_EQUAL_HEX8(0xEFu, g_out[IDEMIP_DHCP6_MSG_OFF_XID + 2u]);

    embed_u16 l = 0u;
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_CLIENTID, &l);
    TEST_ASSERT_NOT_NULL_MESSAGE(d, "sec 18.2.1 makes the Client Identifier a MUST");
    TEST_ASSERT_EQUAL_UINT16((embed_u16)EMBED_SIZEOF(g_duid_a), l);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_duid_a, d, EMBED_SIZEOF(g_duid_a));

    d = out_opt(IDEMIP_DHCP6_OPT_ELAPSED_TIME, &l);
    TEST_ASSERT_NOT_NULL_MESSAGE(d, "sec 18.2.1 makes the Elapsed Time option a MUST");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_ELAPSED_LEN, l);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, rd16(d), "sec 21.9 sets elapsed-time to 0 in the first message");

    d = out_opt(IDEMIP_DHCP6_OPT_IA_NA, &l);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_DHCP6_IA_NA_FIXED_LEN, l, "sec 18.2.1 makes an address hint a MAY");
    TEST_ASSERT_EQUAL_HEX32(0x0A0A0A0Au, rd32(d));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, rd32(d + 4u), "sec 21.4 has a client send T1 as 0");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, rd32(d + 8u), "sec 21.4 has a client send T2 as 0");

    d = out_opt(IDEMIP_DHCP6_OPT_ORO, &l);
    TEST_ASSERT_NOT_NULL_MESSAGE(d, "sec 18.2.1 makes the Option Request option a MUST");
    TEST_ASSERT_EQUAL_UINT16(8u, l);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_DHCP6_OPT_SOL_MAX_RT, rd16(d),
                                     "sec 21.24 makes the SOL_MAX_RT code a MUST in a Solicit's ORO");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_DNS_SERVERS, rd16(d + 2u));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_DOMAIN_LIST, rd16(d + 4u));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_DHCP6_OPT_NTP_SERVER, rd16(d + 6u),
                                     "RFC 5908 sec 5 lets the NTP code go in a Solicit's ORO");

    TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l),
                             "sec 16.2 has a server discard a Solicit that carries a Server Identifier");
    TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, &l),
                             "sec 21.14 is only sent when the client asks for the two-message exchange");
}

// sec 21.14, option-len 0, in a Solicit from a client configured for the two-message exchange.
void test_the_solicit_carries_rapid_commit_when_configured(void)
{
    arm_start(work_a, &g_cfg_rc, 0x00000001u);
    TEST_ASSERT_EQUAL_UINT(56u, build(work_a));
    embed_u16 l = 0xFFFFu;
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, &l));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, l, "sec 21.14 gives the Rapid Commit option option-len 0");
}

// sec 18.2.6 with sec 16.12: an Information-request carries no IA option, and its ORO carries the
// INF_MAX_RT code sec 21.25 requires and the Information Refresh Time code sec 21.23 requires.
void test_a_stateless_client_sends_an_information_request(void)
{
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state);
    TEST_ASSERT_EQUAL_UINT(38u, build(work_b));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_INFORMATION_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);

    embed_u16 l = 0u;
    TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &l),
                             "sec 16.12 has a server discard an Information-request that includes an IA option");
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_CLIENTID, &l));
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_ELAPSED_TIME, &l));
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_ORO, &l);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT16(10u, l);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_DHCP6_OPT_INF_MAX_RT, rd16(d),
                                     "sec 21.25 makes the INF_MAX_RT code a MUST in this ORO");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_DHCP6_OPT_INFO_REFRESH, rd16(d + 2u),
                                     "sec 21.23 makes the Information Refresh Time code a MUST in this ORO");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_DNS_SERVERS, rd16(d + 4u));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_DOMAIN_LIST, rd16(d + 6u));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_NTP_SERVER, rd16(d + 8u));
}

// sec 21.23 forbids the Information Refresh Time code in any ORO but an Information-request's.
void test_only_the_information_request_asks_for_the_refresh_time(void)
{
    arm_start(work_a, &g_cfg_a, 0x00000002u);
    build(work_a);
    embed_u16 l = 0u;
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_ORO, &l);
    TEST_ASSERT_NOT_NULL(d);
    for (embed_u16 i = 0u; i + 1u < l; i = (embed_u16)(i + 2u))
    {
        TEST_ASSERT_TRUE_MESSAGE(rd16(d + i) != IDEMIP_DHCP6_OPT_INFO_REFRESH,
                                 "sec 21.23 forbids this code outside an Information-request's ORO");
    }
}

// sec 7.1 and sec 7.2: the message goes to All_DHCP_Relay_Agents_and_Servers on port 547, from 546.
void test_the_message_goes_to_the_all_agents_multicast_address(void)
{
    static const embed_u8 expect[IDEMIP_IP6_ADDR_LEN] = IDEMIP_DHCP6_ALL_RELAY_AGENTS_AND_SERVERS;
    arm_start(work_a, &g_cfg_a, 0x00000003u);
    build(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expect, IDEMIP_DHCP6_IO(work_a)->dst, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_PORT_SERVER, IDEMIP_DHCP6_IO(work_a)->dst_port);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_PORT_CLIENT, IDEMIP_DHCP6_IO(work_a)->src_port);
}

// Nothing is owed until a tick arms it, and a message is handed out once. Both are BUSY, since the
// next tick can produce one.
void test_build_is_busy_until_a_tick_arms_a_message(void)
{
    bind_ok(work_a, &g_cfg_a);
    IDEMIP_DHCP6_IO(work_a)->start_args.xid = 0x00000004u;
    IDEMIP_DHCP6_IO(work_a)->start_args.now_ms = 0u;
    IDEMIP_DHCP6_IO(work_a)->start_args.rand = 0u;
    Dhcp6.start(work_a);
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP6_IO(work_a)->status, "nothing is owed before a tick");
    tick(work_a, 0u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP6_IO(work_a)->status, "the message is handed out once");
}

// A buffer shorter than the message cannot ever hold it, so it is ERR and not BUSY.
void test_a_buffer_too_short_for_the_message_is_refused(void)
{
    arm_start(work_a, &g_cfg_a, 0x00000005u);
    IDEMIP_DHCP6_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP6_IO(work_a)->build_args.cap = 20u;
    Dhcp6.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP6_IO(work_a)->len);
}

// A buffer under the sec 8 fixed header, and no buffer at all, are refused before a message is written.
void test_a_build_buffer_under_the_fixed_header_is_refused(void)
{
    arm_start(work_a, &g_cfg_a, 0x00000007u);
    IDEMIP_DHCP6_IO(work_a)->build_args.out = g_out;
    IDEMIP_DHCP6_IO(work_a)->build_args.cap = IDEMIP_DHCP6_FIXED_LEN - 1u;
    Dhcp6.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP6_IO(work_a)->len);

    IDEMIP_DHCP6_IO(work_a)->build_args.out = EMBED_NULL;
    IDEMIP_DHCP6_IO(work_a)->build_args.cap = EMBED_SIZEOF(g_out);
    Dhcp6.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP6_IO(work_a)->len);
}

// Every buffer between the sec 8 fixed header and the whole message is refused, wherever in the write
// the room runs out, and none of them comes back with a length.
void test_every_buffer_under_the_whole_message_is_refused(void)
{
    arm_start(work_a, &g_cfg_a, 0x00000008u);
    embed_word full = build(work_a);
    TEST_ASSERT_TRUE(full > IDEMIP_DHCP6_FIXED_LEN);
    for (embed_word cap = IDEMIP_DHCP6_FIXED_LEN; cap < full; cap++)
    {
        Dhcp6.clear(work_a);
        arm_start(work_a, &g_cfg_a, 0x00000008u);
        IDEMIP_DHCP6_IO(work_a)->build_args.out = g_out;
        IDEMIP_DHCP6_IO(work_a)->build_args.cap = cap;
        Dhcp6.build(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                      "a buffer under the whole message was written into");
        TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_DHCP6_IO(work_a)->len);
    }
}

// --- sec 15 and sec 18.2.1, the retransmission schedule -----------------------

// sec 18.2.1: "The first Solicit message from the client on the interface SHOULD be delayed by a
// random amount of time between 0 and SOL_MAX_DELAY."
void test_the_first_solicit_delay_stays_inside_sol_max_delay(void)
{
    for (embed_u32 seed = 0u; seed < 64u; seed++)
    {
        embed_u32 rand = (seed * 2654435761u) ^ 0x5A5A1234u;
        bind_ok(work_a, &g_cfg_a);
        IDEMIP_DHCP6_IO(work_a)->start_args.xid = 0x00000006u;
        IDEMIP_DHCP6_IO(work_a)->start_args.now_ms = 0u;
        IDEMIP_DHCP6_IO(work_a)->start_args.rand = rand;
        Dhcp6.start(work_a);
        embed_u32 d = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_MAX_DELAY_MS, 0u);
        TEST_ASSERT_TRUE_MESSAGE(d <= IDEMIP_DHCP6_SOL_MAX_DELAY_MS, "the first Solicit went out past SOL_MAX_DELAY");
        Dhcp6.clear(work_a);
    }
}

// sec 15: "RT = IRT + RAND*IRT". sec 18.2.1 adds that for the first Solicit "the first RT MUST be
// selected to be strictly greater than IRT by choosing RAND to be strictly greater than 0".
void test_the_first_solicit_rt_is_strictly_greater_than_sol_timeout(void)
{
    for (embed_u32 seed = 0u; seed < 64u; seed++)
    {
        embed_u32 rand = (seed * 40503u) ^ 0x0F1E2D3Cu;
        arm_start(work_a, &g_cfg_a, 0x00000007u);
        embed_u32 rt = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, rand);
        TEST_ASSERT_TRUE_MESSAGE(rt > IDEMIP_DHCP6_SOL_TIMEOUT_MS,
                                 "sec 18.2.1 needs the first Solicit RT strictly past SOL_TIMEOUT");
        TEST_ASSERT_TRUE_MESSAGE(rt <= IDEMIP_DHCP6_SOL_TIMEOUT_MS + rand_bound(IDEMIP_DHCP6_SOL_TIMEOUT_MS),
                                 "the first Solicit RT left the sec 15 RAND bound");
        Dhcp6.clear(work_a);
    }
}

// sec 15: "RT = 2*RTprev + RAND*RTprev" for each later transmission.
void test_each_later_rt_doubles_inside_the_sec_15_bound(void)
{
    arm_start(work_a, &g_cfg_a, 0x00000008u);
    embed_u32 now = 0u;
    embed_u32 prev = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0x13579BDFu) - now;
    for (embed_u32 step = 0u; step < 6u; step++)
    {
        embed_u32 rand = 0x13579BDFu + (step * 0x01010101u);
        now += prev;
        tick(work_a, now, rand);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
        embed_u32 next = due_at_from(work_a, now, now + (8u * prev), rand) - now;
        TEST_ASSERT_TRUE_MESSAGE(next >= (2u * prev) - rand_bound(prev), "RT fell under 2*RTprev minus RAND*RTprev");
        TEST_ASSERT_TRUE_MESSAGE(next <= (2u * prev) + rand_bound(prev), "RT rose past 2*RTprev plus RAND*RTprev");
        prev = next;
    }
}

// sec 15: "MRT specifies an upper bound on the value of RT ... if (RT > MRT) RT = MRT + RAND*MRT".
//
// RFC 9915 sec 18.2.1: "A DHCP client SHOULD choose MRC and MRD values of 0."
void test_the_retransmission_timeout_stops_at_mrt(void)
{
    arm_start(work_a, &g_cfg_a, 0x00000009u);
    embed_u32 now = 0u;
    embed_u32 rt = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0x2468ACE0u) - now;
    for (embed_u32 step = 0u; step < 20u; step++)
    {
        embed_u32 rand = 0x2468ACE0u + (step * 0x11111111u);
        now += rt;
        tick(work_a, now, rand);
        rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_SOL_MAX_RT_MS), rand) - now;
        TEST_ASSERT_TRUE_MESSAGE(rt <= IDEMIP_DHCP6_SOL_MAX_RT_MS + rand_bound(IDEMIP_DHCP6_SOL_MAX_RT_MS),
                                 "RT rose past MRT plus RAND*MRT");
    }
    TEST_ASSERT_TRUE_MESSAGE(rt >= IDEMIP_DHCP6_SOL_MAX_RT_MS - rand_bound(IDEMIP_DHCP6_SOL_MAX_RT_MS),
                             "RT settled under MRT minus RAND*MRT");
}

// sec 21.9: elapsed-time is "measured from the time at which the client sent the first message in the
// message exchange", in hundredths of a second, and 0xffff stands for anything longer than the field.
//
// RFC 9915 sec 15: "The client MUST update an "elapsed-time" value within an Elapsed Time option (see Section 21.9) in
// the retransmitted message."
void test_the_elapsed_time_counts_from_the_first_message(void)
{
    static const embed_u32 at[6] = {
        0u, 99u, 100u, 12345u, IDEMIP_DHCP6_ELAPSED_MAX_MS - 1u, IDEMIP_DHCP6_ELAPSED_MAX_MS};
    for (embed_u32 i = 0u; i < 6u; i++)
    {
        arm_start(work_a, &g_cfg_a, 0x0000000Au);
        tick(work_a, at[i], 0u); // under the first RT, so the message stays owed
        build(work_a);
        embed_u16 l = 0u;
        const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_ELAPSED_TIME, &l);
        TEST_ASSERT_NOT_NULL(d);
        embed_u16 want = (at[i] >= IDEMIP_DHCP6_ELAPSED_MAX_MS) ? 0xFFFFu : (embed_u16)(at[i] / 100u);
        TEST_ASSERT_EQUAL_UINT16(want, rd16(d));
        Dhcp6.clear(work_a);
    }
}

// --- sec 16, message validation ----------------------------------------------

// sec 16: "A client or server MUST discard any received DHCP messages with an unknown message type",
// and sec 16.2 and sec 16.4 through sec 16.14 name every type a client discards outright.
//
// RFC 9915 sec 16.2: "Clients MUST discard any received Solicit messages."
// RFC 9915 sec 16.4: "Clients MUST discard any received Request messages."
// RFC 9915 sec 16.5: "Clients MUST discard any received Confirm messages."
// RFC 9915 sec 16.6: "Clients MUST discard any received Renew messages."
// RFC 9915 sec 16.7: "Clients MUST discard any received Rebind messages."
// RFC 9915 sec 16.8: "Clients MUST discard any received Decline messages."
// RFC 9915 sec 16.9: "Clients MUST discard any received Release messages."
// RFC 9915 sec 16.12: "Clients MUST discard any received Information-request messages."
// RFC 9915 sec 16.13: "Clients MUST discard any received Relay-forward messages."
// RFC 9915 sec 16.14: "Clients and servers MUST discard any received Relay-reply messages."
// RFC 9915 sec 16.11: "Clients MUST discard any Reconfigure message that meets any of the following conditions:"
// RFC 9915 sec 18.2.11: "The message MUST be dropped if it doesn't pass the validation, as explained in Section 16.11"
// RFC 9915 sec 22.3: "a DHCP client MUST discard any Reconfigure message that does not include authentication"
// RFC 5908 sec 5: "If this option appears in messages other than those specified above, the receiver MUST ignore it."
void test_the_client_discards_every_type_it_must(void)
{
    static const embed_u8 reject[12] = {(embed_u8)IDEMIP_DHCP6_SOLICIT,
                                        (embed_u8)IDEMIP_DHCP6_REQUEST,
                                        (embed_u8)IDEMIP_DHCP6_CONFIRM,
                                        (embed_u8)IDEMIP_DHCP6_RENEW,
                                        (embed_u8)IDEMIP_DHCP6_REBIND,
                                        (embed_u8)IDEMIP_DHCP6_RELEASE,
                                        (embed_u8)IDEMIP_DHCP6_DECLINE,
                                        (embed_u8)IDEMIP_DHCP6_RECONFIGURE,
                                        (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST,
                                        (embed_u8)IDEMIP_DHCP6_RELAY_FORW,
                                        (embed_u8)IDEMIP_DHCP6_RELAY_REPL,
                                        200u};
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    for (embed_u32 i = 0u; i < 12u; i++)
    {
        msg_begin(reject[i], 0x00ABCDEFu);
        msg_clientid(&g_cfg_a);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        msg_ia_na(g_cfg_a.iaid, 100u, 200u, g_lease, 300u, 400u, 0, 0u);
        feed(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                      "a type sec 16 has the client discard was accepted");
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    }
}

// sec 16.3 and sec 16.10: the transaction-id "does not match the value the client used" is a discard.
void test_a_message_with_the_wrong_transaction_id_is_discarded(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEEu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 16.3 and sec 16.10: no Server Identifier option is a discard.
void test_a_message_with_no_server_identifier_is_discarded(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}

// sec 16.3: "the contents of the Client Identifier option do not match the client's DUID" is a
// discard, and so is the option being absent.
//
// RFC 9915 sec 11: "Clients and servers MUST treat DUIDs as opaque values and MUST only compare DUIDs for equality."
// RFC 9915 sec 11: "Clients and servers SHOULD NOT in any other way interpret DUIDs."
// RFC 9915 sec 16.10: "the Reply message MUST include a Client Identifier option, and the contents of the Client
// Identifier option MUST match the DUID of the client."
void test_a_message_whose_client_identifier_is_not_ours_is_discarded(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}

// sec 21.1 sizes an option by its own option-len, so one that runs past the message is malformed.
void test_an_option_length_past_the_end_of_the_message_is_refused(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    // a last option header claiming four octets more than the message carries
    put16(g_msg + g_msg_len, IDEMIP_DHCP6_OPT_ELAPSED_TIME);
    put16(g_msg + g_msg_len + 2u, 8u);
    g_msg_len += (embed_word)IDEMIP_DHCP6_OPT_HDR_LEN + 4u;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an Advertise that a malformed option had already spoiled was acted on");
}

// The length has 16 bits, so with a word of 16 bits the end of such an option is not a number of the word. Each length
// here gives an end that is in the message again.
void test_an_option_length_near_65535_is_refused(void)
{
    static const embed_u16 lens[] = {0xFFFFu, 0xFFFCu, 0xFFC0u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(lens) / EMBED_SIZEOF(lens[0]); i++)
    {
        arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
        msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
        msg_clientid(&g_cfg_a);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
        msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
        put16(g_msg + g_msg_len, IDEMIP_DHCP6_OPT_ELAPSED_TIME);
        put16(g_msg + g_msg_len + 2u, lens[i]);
        g_msg_len += IDEMIP_DHCP6_OPT_HDR_LEN;
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    }
}

// RFC 9915 sec 16: "Clients, relay agents, and servers MUST NOT discard messages that contain unknown options
// ... These options should be ignored as if they were not present."
void test_an_unknown_option_does_not_discard_the_message(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    (void)msg_opt(0x7FFFu, 5u);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 21.1 sizes every option by its own option-len, inside an IA_NA as much as at the top level. A
// member claiming more than the IA_NA carries stops the walk, so no address comes out of it.
void test_an_option_past_the_end_of_its_ia_na_is_refused(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    embed_u8 *ia =
        msg_opt(IDEMIP_DHCP6_OPT_IA_NA, (embed_u16)(IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN));
    put32(ia, g_cfg_a.iaid);
    put32(ia + 4u, 0u);
    put32(ia + 8u, 0u);
    // an IA Address header whose body the IA_NA's own option-len does not reach
    put16(ia + IDEMIP_DHCP6_IA_NA_FIXED_LEN, IDEMIP_DHCP6_OPT_IAADDR);
    put16(ia + IDEMIP_DHCP6_IA_NA_FIXED_LEN + 2u, IDEMIP_DHCP6_IAADDR_FIXED_LEN);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an address was read out of an IA_NA that does not carry one");
}

// sec 11.1: a DUID is "at least 1 octet and at most 128 octets" behind a 2-octet type code, so a
// Server Identifier of two octets names no server and the message that carries it names none either.
void test_a_server_identifier_under_three_octets_is_refused(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, 2u);
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an Advertise naming no valid server was taken");
}

// --- sec 18.2.9, Advertise selection ----------------------------------------

// sec 18.2.1: "If the client receives a valid Advertise message that includes a Preference option with
// a preference value of 255, the client immediately begins a client-initiated message exchange."
//
// RFC 9915 sec 18.2.1: "A client MUST collect valid Advertise messages for the first RT seconds, unless it receives a
// valid Advertise message with a preference value of 255."
void test_a_preference_of_255_requests_at_once(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 18.2.1: a lesser preference keeps the client collecting, and "If the first RT elapses and the
// client has received a valid Advertise message, the client SHOULD continue with a client-initiated
// message exchange by sending a Request message."
//
// RFC 9915 sec 18.2.1: "A client MUST collect valid Advertise messages for the first RT seconds, unless it receives a
// valid Advertise message with a preference value of 255."
void test_a_lesser_preference_waits_for_the_first_rt(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(10u);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.1 collects Advertise messages until the first RT elapses");
    tick(work_a, 2u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 18.2.9: "Those Advertise messages with the highest server preference value SHOULD be preferred
// over all other Advertise messages", and sec 21.8 gives one without the option a preference of 0.
void test_the_highest_preference_advertise_wins(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(10u);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid2, (embed_u16)EMBED_SIZEOF(g_sduid2));
    msg_pref(20u);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease2, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_lease2, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN,
                                         "the better preference did not replace the earlier Advertise");

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(5u);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_lease2, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN,
                                         "a worse preference replaced the recorded Advertise");

    tick(work_a, 2u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u); // the first RT elapses, so the Request begins
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 2u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u); // and this one arms its first transmission
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    embed_u16 l = 0u;
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_sduid2, d, EMBED_SIZEOF(g_sduid2),
                                         "the Request went to a server other than the preferred one");
}

// sec 18.2.9: "The client MUST ignore any Advertise message that contains no addresses ... with the
// exception that the client MUST process an included SOL_MAX_RT option."
//
// RFC 9915 sec 18.2.9: "The client ignoring an Advertise message MUST NOT restart the Solicit retransmission timer."
void test_an_advertise_with_no_address_is_ignored(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
    tick(work_a, 2u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an ignored Advertise still started a Request exchange");
}

// sec 18.2.9 and sec 21.24: the SOL_MAX_RT option is taken "even if ... the Advertise message will be
// discarded by the client", and sec 21.24 has the client "ignore any SOL_MAX_RT option values that are
// less than 60 or more than 86400".
//
// RFC 9915 sec 21.24: "the client MUST set its internal SOL_MAX_RT parameter to the value contained in the SOL_MAX_RT
// option."
// RFC 9915 sec 18.2.9: "MUST process an included SOL_MAX_RT option"
// RFC 9915 sec 21.24: "MUST be in this range: 60 <= 'value' <= 86400 (1 day)."
// RFC 7084 sec 4.2: "The CE router MUST support the SOL_MAX_RT option"
void test_sol_max_rt_is_taken_from_a_discarded_advertise(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_SOL_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), IDEMIP_DHCP6_MAX_RT_MIN_S);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status, "sec 18.2.9 ignores this Advertise");

    embed_u32 bound = IDEMIP_DHCP6_MAX_RT_MIN_S * 1000u;
    embed_u32 now = 0u;
    embed_u32 rt = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u) - now;
    for (embed_u32 step = 0u; step < 12u; step++)
    {
        now += rt;
        tick(work_a, now, 0u);
        rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_SOL_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_TRUE_MESSAGE(rt <= bound + rand_bound(bound),
                             "the sec 21.24 override was not applied to the Solicit MRT");
}

// sec 21.24: an override outside 60 through 86400 is ignored, so the default MRT stands.
//
// RFC 9915 sec 21.24: "MUST be in this range: 60 <= 'value' <= 86400 (1 day)."
void test_a_sol_max_rt_outside_its_range_is_ignored(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_SOL_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), IDEMIP_DHCP6_MAX_RT_MIN_S - 1u);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 0, 0u);
    feed(work_a);

    embed_u32 now = 0u;
    embed_u32 rt = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u) - now;
    for (embed_u32 step = 0u; step < 12u; step++)
    {
        now += rt;
        tick(work_a, now, 0u);
        rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_SOL_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_TRUE_MESSAGE(rt > IDEMIP_DHCP6_MAX_RT_MIN_S * 1000u,
                             "a SOL_MAX_RT under sec 21.24's floor of 60 seconds was applied");
}

// sec 18.2.9: "A client SHOULD only update its SOL_MAX_RT and INF_MAX_RT values if all received
// Advertise messages that contained the corresponding option specified the same value; otherwise, it
// should use the default value." Two servers answering one Solicit with different values leave the
// sec 7.6 default in force, and a third Advertise repeating the first value does not bring it back:
// the disagreement stands for the rest of the exchange.
void test_two_advertises_that_disagree_on_sol_max_rt_leave_the_default(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    embed_u32 low = IDEMIP_DHCP6_MAX_RT_MIN_S;
    embed_u32 high = 2u * IDEMIP_DHCP6_MAX_RT_MIN_S;
    const embed_u32 offered[3] = {low, high, low};
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
        msg_clientid(&g_cfg_a);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        put32(msg_opt(IDEMIP_DHCP6_OPT_SOL_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), offered[i]);
        msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 0, 0u);
        feed(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                      "an Advertise with no address ended the Solicit");
    }

    embed_u32 now = 0u;
    embed_u32 rt = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u) - now;
    for (embed_u32 step = 0u; step < 12u; step++)
    {
        now += rt;
        tick(work_a, now, 0u);
        rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_SOL_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_TRUE_MESSAGE(rt > high * 1000u, "sec 18.2.9 holds the default when the Advertises disagree");
}

// sec 16.3 and sec 18.2.9: an Advertise answers a Solicit and nothing else, so one that arrives while
// a later exchange is running is discarded however good its offer is.
void test_an_advertise_outside_the_solicit_is_ignored(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid2, (embed_u16)EMBED_SIZEOF(g_sduid2));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease2, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                  "an Advertise was taken while a Request exchange was running");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN,
                                         "the second Advertise moved the address the Request is asking for");
}

// --- sec 21.4 and sec 21.6, the lease ---------------------------------------

// sec 18.2.10.1 with sec 21.4 and sec 21.6: the Reply's IA_NA and IA Address set T1, T2 and the two
// lifetimes, and the client lands in BOUND.
void test_a_reply_assigns_the_lease_from_the_ia_na(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_DHCP6_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(200u, IDEMIP_DHCP6_IO(work_a)->t2_s);
    TEST_ASSERT_EQUAL_UINT32(300u, IDEMIP_DHCP6_IO(work_a)->preferred_s);
    TEST_ASSERT_EQUAL_UINT32(400u, IDEMIP_DHCP6_IO(work_a)->valid_s);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_STATUS_SUCCESS, IDEMIP_DHCP6_IO(work_a)->status_code);
}

// sec 21.4: "If a client receives an IA_NA with T1 greater than T2 and both T1 and T2 are greater
// than 0, the client discards the IA_NA option."
void test_an_ia_na_with_t1_past_t2_is_discarded(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 300u, 200u, g_lease, 100u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 21.6: "The client MUST discard any addresses for which the preferred lifetime is greater than
// the valid lifetime", and sec 18.2.10.1 discards a lease whose valid lifetime is 0.
void test_an_unusable_address_is_discarded(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 100u, 200u, g_lease, 500u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                  "a preferred lifetime past the valid lifetime was accepted");

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 100u, 200u, g_lease, 0u, 0u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                  "a valid lifetime of 0 was taken as a lease");

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 100u, 200u, g_lease, 400u, 500u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status, "a good address was discarded");
}

// sec 21.4: an IA_NA whose IAID is not this client's is not this client's binding.
void test_an_ia_na_with_another_iaid_is_not_taken(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid ^ 0xFFFFFFFFu, 100u, 200u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 21.4 and sec 21.13: "The status of any operations involving this IA_NA is indicated in a Status
// Code option ... in the IA_NA-options field", and NoAddrsAvail leaves the client without a lease.
void test_a_no_addrs_avail_status_inside_the_ia_na_stops_the_lease(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 1, (embed_u16)IDEMIP_DHCP6_STATUS_NO_ADDRS_AVAIL);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_STATUS_NO_ADDRS_AVAIL, IDEMIP_DHCP6_IO(work_a)->status_code);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 21.4 carries the lease in the IA_NA, so a Reply with none assigns nothing and leaves the Request
// exchange where it was, still asking.
// RFC 9915 sec 21.1 Figure 12 puts an option-len in front of every option's data, and sec 21 gives
// each option a length that data must have. An option carrying some other length is not that option:
// it is stepped over and the message is read as though it were not there, which for each of these is
// the same as a message that never carried it. A server that sends one gets no benefit from it.
void test_an_option_of_the_wrong_length_is_read_as_though_it_were_absent(void)
{
    static const struct
    {
        embed_u16 code;
        embed_u16 len;
        const char *why;
    } rows[] = {
        {IDEMIP_DHCP6_OPT_SOL_MAX_RT, 3u, "sec 21.24 makes SOL_MAX_RT four octets"},
        {IDEMIP_DHCP6_OPT_PREFERENCE, 0u, "sec 21.8 makes the preference one octet"},
        {IDEMIP_DHCP6_OPT_DNS_SERVERS, 20u, "RFC 3646 sec 3 makes the list a multiple of sixteen"},
        {IDEMIP_DHCP6_OPT_DNS_SERVERS, 0u, "RFC 3646 sec 3 lists at least one server"},
        {IDEMIP_DHCP6_OPT_INFO_REFRESH, 3u, "sec 21.23 makes the refresh time four octets"},
        {IDEMIP_DHCP6_OPT_STATUS_CODE, 1u, "sec 21.13 puts a two-octet code in front of the message"},
        {IDEMIP_DHCP6_OPT_IA_NA, 8u, "sec 21.4 puts an IAID and two times in front of the options"},
    };

    for (embed_word r = 0u; r < (EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0])); r++)
    {
        Dhcp6.clear(work_a);
        arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
        build(work_a);

        msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
        msg_clientid(&g_cfg_a);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
        (void)msg_opt(rows[r].code, rows[r].len);
        if (rows[r].code != IDEMIP_DHCP6_OPT_PREFERENCE)
        {
            // sec 18.2.1 takes the first advertisement outright at preference 255, so the exchange
            // does not have to wait out the collection window to show what the option did.
            msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
        }
        feed(work_a);

        // An ill-formed preference is no preference, so that one row waits where sec 18.2.1 leaves a
        // client with nothing to prefer; every other row still moves on the address it was offered.
        const int soliciting = (rows[r].code == IDEMIP_DHCP6_OPT_PREFERENCE);
        const int want = soliciting ? IDEMIP_DHCP6_SOLICITING : IDEMIP_DHCP6_REQUESTING;
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, IDEMIP_DHCP6_IO(work_a)->state, rows[r].why);
    }
}

// The same reading of a server identifier, which sec 11.1 bounds: a DUID is "at least 1 octet and at
// most 128 octets" of type-specific data behind its two-octet type code. sec 16 discards a message
// whose Server Identifier is not one - there is no server to address the next message to.
//
// RFC 9915 sec 11: "Clients and servers MUST NOT restrict DUIDs to the types defined in this document"
void test_a_server_identifier_outside_its_bounds_is_not_one(void)
{
    static const embed_u16 lens[] = {2u, (embed_u16)(IDEMIP_DHCP6_DUID_MAX + 1u)};

    for (embed_word r = 0u; r < (EMBED_SIZEOF(lens) / EMBED_SIZEOF(lens[0])); r++)
    {
        Dhcp6.clear(work_a);
        arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
        build(work_a);

        msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
        msg_clientid(&g_cfg_a);
        fill_bytes(msg_opt(IDEMIP_DHCP6_OPT_SERVERID, lens[r]), 0xAB, lens[r]);
        msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
        feed(work_a);

        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                      "a DUID outside sec 11.1's bounds was taken as a server");
    }
}

// RFC 9915 sec 21.4: "If a client receives an IA_NA with T1 greater than T2 and both T1 and T2 are
// greater than 0, the client discards the IA_NA option and processes the remainder of the message as
// though the server had not included the invalid IA_NA option." The two times name when the lease is
// renewed and when it is rebound, and one that comes after the other names neither.
void test_an_ia_na_whose_t1_is_after_its_t2_is_not_an_ia_na(void)
{
    Dhcp6.clear(work_a);
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 200u, 100u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an IA_NA whose T1 is after its T2 offered an address");
}

// sec 21.4: T1 or T2 of zero leaves the time to the client, and the same section recommends what to
// pick: "Recommended values for T1 and T2 are 0.5 and 0.8 times the shortest preferred lifetime of
// the addresses in the IA that the server is willing to extend, respectively. If the 'shortest'
// preferred lifetime is 0xffffffff ('infinity'), the recommended T1 and T2 values are also
// 0xffffffff." Each of the two is derived on its own, so a server may name one and leave the other.
void test_the_client_derives_whichever_of_t1_and_t2_the_server_left_at_zero(void)
{
    static const struct
    {
        embed_u32 t1;
        embed_u32 t2;
        embed_u32 preferred;
        const char *why;
    } rows[] = {
        {0u, 0u, 1000u, "neither time was derived from the preferred lifetime"},
        {100u, 0u, 1000u, "T2 was not derived beside a T1 the server named"},
        {0u, 900u, 1000u, "T1 was not derived beside a T2 the server named"},
        {0u, 0u, IDEMIP_DHCP6_INFINITY, "an infinite preferred lifetime did not make both infinite"},
        {100u, 0u, IDEMIP_DHCP6_INFINITY, "T2 beside a named T1 did not become infinite"},
        {0u, 900u, IDEMIP_DHCP6_INFINITY, "T1 beside a named T2 did not become infinite"},
    };

    for (embed_word r = 0u; r < (EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0])); r++)
    {
        Dhcp6.clear(work_a);
        arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
        build(work_a);

        msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
        msg_clientid(&g_cfg_a);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
        msg_ia_na(g_cfg_a.iaid, rows[r].t1, rows[r].t2, g_lease, rows[r].preferred, IDEMIP_DHCP6_INFINITY, 0, 0u);
        feed(work_a);

        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state, rows[r].why);
    }
}

// sec 21.4's IA_NA carries the address in an IA Address option inside it, so an IA_NA with none - or
// with one too short to hold sec 21.6 Figure 17's address and two lifetimes - offers nothing.
void test_an_ia_na_with_no_usable_address_option_offers_nothing(void)
{
    Dhcp6.clear(work_a);
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    // An IA_NA whose only sub-option is an IA Address four octets short of Figure 17.
    const embed_u16 short_addr = (embed_u16)(IDEMIP_DHCP6_IAADDR_FIXED_LEN - 4u);
    const embed_u16 body = (embed_u16)(IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN + short_addr);
    embed_u8 *ia = msg_opt(IDEMIP_DHCP6_OPT_IA_NA, body);
    put32(ia, g_cfg_a.iaid);
    put32(ia + 4u, 0u);
    put32(ia + 8u, 0u);
    embed_u8 *sub = ia + IDEMIP_DHCP6_IA_NA_FIXED_LEN;
    put16(sub, IDEMIP_DHCP6_OPT_IAADDR);
    put16(sub + 2u, short_addr);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = sub + IDEMIP_DHCP6_OPT_HDR_LEN, .at = g_lease,
               .size = IDEMIP_IP6_ADDR_LEN);
    feed(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an IA Address too short to read was read");
}

void test_a_reply_with_no_ia_na_assigns_nothing(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 0u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a Reply carrying no IA_NA bound the client to nothing");
    tick(work_a, due_at(work_a, 4u * IDEMIP_DHCP6_REQ_TIMEOUT_MS, 0u), 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(IDEMIP_DHCP6_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE],
                                   "the Request exchange stopped on a Reply that assigned nothing");
}

// sec 14.2 and sec 21.4: T1 or T2 of 0 leaves the time to the client. sec 21.4 recommends 0.5 and 0.8
// of the shortest preferred lifetime, taken here as x>>1 and (x>>1)+(x>>2)+(x>>5).
//
// RFC 9915 sec 14.2: "When T1 and/or T2 values are set to 0, the client MUST choose a time to avoid message storms."
// RFC 9915 sec 14.2: "it MUST NOT transmit immediately."
// RFC 9915 sec 18.2.4: "The client MUST follow the rules defined in Section 14.2."
// RFC 9915 sec 21.4: "The client MUST follow the rules defined in Section 14.2."
// RFC 9915 sec 21.21: "The client MUST follow the rules defined in Section 14.2."
void test_a_zero_t1_and_t2_are_chosen_by_the_client(void)
{
    to_bound(work_a, &g_cfg_a, 0u, 0u, 1000u, 2000u);
    TEST_ASSERT_EQUAL_UINT32(1000u >> 1u, IDEMIP_DHCP6_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32((1000u >> 1u) + (1000u >> 2u) + (1000u >> 5u), IDEMIP_DHCP6_IO(work_a)->t2_s);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DHCP6_IO(work_a)->t1_s <= IDEMIP_DHCP6_IO(work_a)->t2_s,
                             "the client-picked T1 landed past T2");
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DHCP6_IO(work_a)->t2_s != 0u, "sec 14.2 forbids transmitting immediately");
}

// sec 21.4: "If the 'shortest' preferred lifetime is 0xffffffff ('infinity'), the recommended T1 and
// T2 values are also 0xffffffff", and sec 7.7 has such a client never renew or rebind.
void test_an_infinite_preferred_lifetime_makes_t1_and_t2_infinite(void)
{
    to_bound(work_a, &g_cfg_a, 0u, 0u, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_IO(work_a)->t2_s);
    tick(work_a, 0xF0000000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 7.7 never renews an IA with T1 at infinity");
}

// sec 14.1 bounds the rate a client transmits at, so a client-picked T1 or T2 that the sec 21.4
// fractions round down to zero takes a floor rather than a deadline already in the past.
void test_a_client_picked_t1_or_t2_never_lands_on_zero(void)
{
    to_bound(work_a, &g_cfg_a, 0u, 0u, 1u, 2u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DHCP6_IO(work_a)->t1_s != 0u, "sec 14.1 forbids transmitting immediately");
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DHCP6_IO(work_a)->t2_s != 0u, "sec 14.1 forbids transmitting immediately");
    TEST_ASSERT_TRUE(IDEMIP_DHCP6_IO(work_a)->t1_s <= IDEMIP_DHCP6_IO(work_a)->t2_s);
    tick(work_a, 0u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a T1 of zero renewed at the millisecond the Reply arrived");
}

// sec 18.2.5: the leases are gone once "the valid lifetimes of all leases across all IAs have expired",
// "at which time the client uses the Solicit message to locate a new DHCP server". A server is free to
// put T1 past the valid lifetime, and then BOUND is where that deadline lands.
//
// RFC 9915 sec 18.2.13: "The client SHOULD also try to obtain new bindings and other configuration information from a
// new server for the same interface."
void test_a_bound_lease_that_reaches_its_valid_lifetime_starts_over(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 10u, 20u);
    tick(work_a, 19999u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 20000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a lease held past its valid lifetime did not send the client back to Solicit");
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
}

// --- sec 18.2.2 Request ------------------------------------------------------

// sec 18.2.2 and sec 21.3: the Request names the destination server, carries the client's DUID, an
// Elapsed Time option, an IA option and an ORO, and sec 21.6 has the client send zeroed lifetimes.
void test_the_request_names_the_server_and_the_offered_address(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    tick(work_a, 0u, 0u);
    // 4 header, 12 Server Identifier, 14 Client Identifier, 6 Elapsed Time, 44 IA_NA with its IA
    // Address, 10 Option Request.
    TEST_ASSERT_EQUAL_UINT(92u, build(work_a));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);

    embed_u16 l = 0u;
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l);
    TEST_ASSERT_NOT_NULL_MESSAGE(d, "sec 18.2.2 makes the Server Identifier a MUST");
    TEST_ASSERT_EQUAL_UINT16((embed_u16)EMBED_SIZEOF(g_sduid), l);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_sduid, d, EMBED_SIZEOF(g_sduid));
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_CLIENTID, &l));
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_ELAPSED_TIME, &l));
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_ORO, &l));

    d = out_opt(IDEMIP_DHCP6_OPT_IA_NA, &l);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_DHCP6_IAADDR_FIXED_LEN,
                             l);
    const embed_u8 *sub = d + IDEMIP_DHCP6_IA_NA_FIXED_LEN;
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_IAADDR, rd16(sub));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IAADDR_FIXED_LEN, rd16(sub + 2u));
    const embed_u8 *a = sub + IDEMIP_DHCP6_OPT_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, a, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, rd32(a + IDEMIP_IP6_ADDR_LEN),
                                     "sec 21.6 has a client send preferred-lifetime as 0");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, rd32(a + IDEMIP_IP6_ADDR_LEN + 4u),
                                     "sec 21.6 has a client send valid-lifetime as 0");
}

// sec 16.1: "A client MUST leave the transaction ID unchanged in retransmissions of a message", and
// each new exchange gets a new one.
void test_the_transaction_id_holds_across_retransmissions(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    TEST_ASSERT_EQUAL_HEX8(0xABu, g_out[IDEMIP_DHCP6_MSG_OFF_XID]);
    tick(work_a, 2u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0x99u);
    build(work_a);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xABu, g_out[IDEMIP_DHCP6_MSG_OFF_XID], "the retransmission changed the xid");
    TEST_ASSERT_EQUAL_HEX8(0xCDu, g_out[IDEMIP_DHCP6_MSG_OFF_XID + 1u]);
    TEST_ASSERT_EQUAL_HEX8(0xEFu, g_out[IDEMIP_DHCP6_MSG_OFF_XID + 2u]);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    tick(work_a, 2u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0x00778899u);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0x00778899u, IDEMIP_DHCP6_IO(work_a)->xid,
                                    "sec 16.1 wants a new transaction-id for a new exchange");
}

// sec 15 with sec 18.2.2's MRC of REQ_MAX_RC: "the message exchange fails once the client has
// transmitted the message MRC times", and sec 18.2.2 then takes an action, here the sec 18 discovery.
void test_the_request_gives_up_after_req_max_rc_transmissions(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);

    embed_u32 now = 0u;
    embed_u32 sent = 0u;
    for (embed_u32 step = 0u; step < 40u; step++)
    {
        tick(work_a, now, 0u);
        if (build(work_a) > 0u && g_out[IDEMIP_DHCP6_MSG_OFF_TYPE] == (embed_u8)IDEMIP_DHCP6_REQUEST)
        {
            sent++;
        }
        if (IDEMIP_DHCP6_IO(work_a)->state != IDEMIP_DHCP6_REQUESTING)
        {
            break;
        }
        now = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_REQ_MAX_RT_MS), 0u);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_REQ_MAX_RC, sent,
                                     "the Request exchange did not stop at sec 7.6's REQ_MAX_RC");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.2's failed exchange did not restart sec 18 discovery");
}

// --- sec 18.2.10, Reply handling --------------------------------------------

// RFC 9915 sec 16 makes the UseMulticast status code, number 5, obsolete: clients "should no longer send
// messages to a server's unicast address nor receive the UseMulticast status code". A Reply that has it gets no
// message at once, so it cannot drive the client. The sec 15 timer sends the Request again.
void test_an_obsolete_use_multicast_reply_sends_nothing_at_once(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    tick(work_a, 0u, 0u);
    build(work_a);
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_status(5u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, build(work_a), "an obsolete status code sent a message");
    tick(work_a, 2u * IDEMIP_DHCP6_REQ_TIMEOUT_MS, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
}

// RFC 9915 sec 14.1: "A DHCPv6 client MUST limit the rate of DHCP messages it transmits or retransmits." It names
// this loop: "a client rejects a server's response, repeats the request and gets the same server response". Here
// the server answers each Solicit at once with a preference of 255, and each Request with NotOnLink. A message
// past the limit is BUSY, and it goes when the bucket has a message again.
//
// RFC 9915 sec 14.1: "A transmission rate limit SHOULD be configurable."
// RFC 9915 sec 14.2: "The client MUST choose renew and rebind times to not violate rate-limiting restrictions as
// defined in Section 14.1."
// RFC 9915 sec 18.2.10: "the client MUST limit the rate at which it retransmits the message and limit the duration of
// the time during which it retransmits the message"
void test_a_server_that_refuses_each_request_does_not_get_a_message_storm(void)
{
    const embed_u32 span_ms = 60000u;
    embed_u32 sent = 0u;
    embed_u32 refused = 0u;
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    for (embed_u32 now = 0u; now < span_ms; now += 10u)
    {
        tick(work_a, now, 0u);
        if (build(work_a) == 0u)
        {
            refused += (IDEMIP_DHCP6_IO(work_a)->status == IDEMIP_BUSY) ? 1u : 0u;
            continue;
        }
        sent++;
        const embed_bool solicit = (g_out[IDEMIP_DHCP6_MSG_OFF_TYPE] == (embed_u8)IDEMIP_DHCP6_SOLICIT);
        msg_begin(solicit ? (embed_u8)IDEMIP_DHCP6_ADVERTISE : (embed_u8)IDEMIP_DHCP6_REPLY,
                  IDEMIP_DHCP6_IO(work_a)->xid);
        msg_clientid(&g_cfg_a);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        if (solicit)
        {
            msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
            msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
        }
        else
        {
            msg_status((embed_u16)IDEMIP_DHCP6_STATUS_NOT_ON_LINK);
        }
        feed(work_a);
    }
    TEST_ASSERT_LESS_OR_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_RATE_BUCKET + (span_ms / IDEMIP_DHCP6_RATE_TOKEN_MS), sent,
                                             "the client passed the rate limit");
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32_MESSAGE(span_ms / IDEMIP_DHCP6_RATE_TOKEN_MS, sent,
                                                "the limit stopped the client");
    TEST_ASSERT_GREATER_THAN_UINT32(0u, refused);
}

// The limit is on the interface and not on the exchange, so a stop and a start do not fill the bucket.
void test_a_restart_does_not_fill_the_bucket_of_the_rate_limit(void)
{
    embed_u32 sent = 0u;
    bind_ok(work_a, &g_cfg_a);
    for (embed_u32 round = 0u; round < (IDEMIP_DHCP6_RATE_BUCKET + 5u); round++)
    {
        IDEMIP_DHCP6_IO(work_a)->start_args = (Dhcp6StartArgs){.xid = 0x00ABCDEFu};
        Dhcp6.start(work_a);
        tick(work_a, 0u, 0u);
        sent += (build(work_a) > 0u) ? 1u : 0u;
        Dhcp6.stop(work_a);
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP6_RATE_BUCKET, sent);
}

// RFC 9915 sec 16: "Clients SHOULD NOT accept multicast messages." The same octets to the unicast address are good.
void test_a_message_to_a_multicast_address_is_discarded(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    IDEMIP_DHCP6_IO(work_a)->input_args.multicast = EMBED_TRUE;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    IDEMIP_DHCP6_IO(work_a)->input_args.multicast = EMBED_FALSE;
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
}

// RFC 9915 sec 18.2.10.5: an option that a Reply does not have again is revoked. The Reply to a Confirm has no
// configuration, so it revokes nothing. The caller tells the two apart by @ref Dhcp6Io::configured.
//
// RFC 9915 sec 18.2.10.5: "the client SHOULD stop using the previously received configuration information."
// RFC 9915 sec 18.2.10.5: "a client that previously received an NTP server address from the DHCP server and does not
// receive it anymore MUST stop using the configured NTP server address."
void test_a_reply_that_revokes_an_option_is_not_a_confirm_reply(void)
{
    const Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_a);
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    TEST_ASSERT_TRUE(io->configured);

    Dhcp6.confirm(work_a);
    tick(work_a, 0u, 0u);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, io->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_SUCCESS);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, io->state);
    TEST_ASSERT_FALSE_MESSAGE(io->configured, "a Confirm Reply revoked the configuration");

    tick(work_a, 100000u, 0u);
    tick(work_a, 100000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, io->state);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, io->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 100u, 200u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, io->state);
    TEST_ASSERT_TRUE_MESSAGE(io->configured, "the Reply to a Renew is all of the configuration");
    TEST_ASSERT_EQUAL_UINT8(0u, io->dns_count);
}

// sec 18.2.10.1: "If the client receives a NotOnLink status from the server in response to ... a
// Request, the client can either reissue the message without specifying any addresses or restart the
// DHCP server discovery process."
void test_not_on_link_restarts_the_discovery_process(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    tick(work_a, 0u, 0u);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_NOT_ON_LINK);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
}

// sec 18.2.1: a Rapid Commit Solicit takes a Reply that carries a Rapid Commit option, and "will
// discard any Reply messages that do not contain the Rapid Commit option".
void test_a_rapid_commit_reply_binds_straight_from_soliciting(void)
{
    arm_start(work_a, &g_cfg_rc, 0x00ABCDEFu);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&g_cfg_rc);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_rc.iaid, 100u, 200u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                  "a Reply without a Rapid Commit option was accepted");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&g_cfg_rc);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    (void)msg_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, 0u);
    msg_ia_na(g_cfg_rc.iaid, 100u, 200u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN);
}

// sec 18.2.1: a client that did not ask for the two-message exchange discards the Rapid Commit Reply.
void test_a_client_without_rapid_commit_discards_the_reply(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    (void)msg_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, 0u);
    msg_ia_na(g_cfg_a.iaid, 100u, 200u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 18.2.1 binds a Rapid Commit client straight out of SOLICITING, which sec 21.4 still needs an
// IA_NA for. Without one there is nothing to bind to and the Solicit is still running.
void test_a_rapid_commit_reply_with_no_lease_binds_nothing(void)
{
    arm_start(work_a, &g_cfg_rc, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&g_cfg_rc);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    (void)msg_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a Rapid Commit Reply with no IA_NA bound the client to nothing");
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
}

// --- sec 18.2.4 and sec 18.2.5, Renew and Rebind ----------------------------

// sec 18.2.4: "At time T1, the client initiates a Renew/Reply message exchange", and sec 18.2.5 has
// the exchange "terminated when the earliest time T2 is reached, at which point the client begins the
// Rebind message exchange". sec 18.2.5 drops the Server Identifier from the Rebind.
//
// RFC 9915 sec 21.4: "the client MUST use the values in the T1 and T2 fields for the T1 and T2 times, unless values in
// those fields are 0."
void test_t1_starts_the_renew_and_t2_the_rebind(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 9999u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state, "the Renew started before T1");
    tick(work_a, 10000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 10000u, 0u);
    TEST_ASSERT_EQUAL_UINT(92u, build(work_a));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_RENEW, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    embed_u16 l = 0u;
    TEST_ASSERT_NOT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l),
                                 "sec 18.2.4 makes the Server Identifier a MUST in a Renew");

    tick(work_a, 20000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 20000u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_REBIND, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l),
                             "sec 18.2.5 does not include the Server Identifier in a Rebind");
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &l));
}

// sec 18.2.10.1: the client "Sends a Request message to the server that responded if any of the IAs
// in the Reply message contain the NoBinding status code." Without it a Renew answered that way just
// keeps retransmitting until its MRD is spent, which is minutes to hours to recover a binding that
// one Request would have restored.
void test_a_no_binding_reply_to_a_renew_sends_a_request(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 10000u, 0u);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 1, (embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.10.1 answers NoBinding with a Request");
    tick(work_a, 10000u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(IDEMIP_DHCP6_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE],
                                   "the message after a NoBinding Reply is not a Request");
}

// The same sentence over the Rebind. sec 18.2.5 sends that one to no particular server, so the
// Request that follows can only go to the server whose Reply named itself.
void test_a_no_binding_reply_to_a_rebind_sends_a_request(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    tick(work_a, 20000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 20000u, 0u);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid2, (embed_u16)EMBED_SIZEOF(g_sduid2));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 1, (embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.10.1 answers NoBinding with a Request from REBINDING too");
    tick(work_a, 20000u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    embed_u16 l = 0u;
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(g_sduid2), l);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_sduid2, d, EMBED_SIZEOF(g_sduid2),
                                         "the Request named a server other than the one that answered");
}

// sec 18.2.5: the Rebind "is terminated when the valid lifetimes of all leases across all IAs have
// expired, at which time the client uses the Solicit message to locate a new DHCP server".
void test_the_rebind_ends_when_the_valid_lifetime_expires(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    tick(work_a, 20000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 400000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
}

// sec 18.2.10.1: a Reply to a Renew updates the lifetimes and the client is BOUND again.
void test_a_reply_to_the_renew_extends_the_lease(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    tick(work_a, 10000u, 0u);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 500u, 800u, g_lease, 900u, 1000u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(500u, IDEMIP_DHCP6_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(800u, IDEMIP_DHCP6_IO(work_a)->t2_s);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_DHCP6_IO(work_a)->valid_s);
    tick(work_a, 10000u + 499999u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 21.4 counts T1 from the reception of the Reply");
}

// sec 15: "RT = 2*RTprev + RAND*RTprev" and "MRT specifies an upper bound on the value of RT". sec 7.6
// puts the Renew's at REN_MAX_RT, and the exchange runs to T2, which is far enough out here to reach it.
void test_the_renew_retransmits_under_ren_max_rt(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 100000u, 200000u, 300000u);
    embed_u32 now = 10000u;
    tick(work_a, now, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, now, 0u);
    embed_u32 rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_REN_TIMEOUT_MS), 0u) - now;
    for (embed_u32 step = 0u; step < 12u; step++)
    {
        TEST_ASSERT_TRUE_MESSAGE(rt <= IDEMIP_DHCP6_REN_MAX_RT_MS + rand_bound(IDEMIP_DHCP6_REN_MAX_RT_MS),
                                 "the Renew RT climbed past REN_MAX_RT");
        now += rt;
        tick(work_a, now, 0u);
        rt = due_at_from(work_a, now, now + (8u * IDEMIP_DHCP6_REN_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state, "the Renew ended before T2");
    // A tick that draws 0 takes RAND at 0 too, so the ladder is 2*RTprev exactly and the ceiling is the
    // bare MRT rather than MRT + RAND*MRT.
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_REN_MAX_RT_MS, rt,
                                     "the Renew RT never settled on its sec 7.6 ceiling");
}

// The same for the Rebind, whose sec 7.6 ceiling is REB_MAX_RT and whose sec 18.2.5 deadline is the
// valid lifetime.
void test_the_rebind_retransmits_under_reb_max_rt(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 200000u, 300000u);
    embed_u32 now = 20000u;
    tick(work_a, 10000u, 0u);
    tick(work_a, now, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, now, 0u);
    embed_u32 rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_REB_TIMEOUT_MS), 0u) - now;
    for (embed_u32 step = 0u; step < 12u; step++)
    {
        TEST_ASSERT_TRUE_MESSAGE(rt <= IDEMIP_DHCP6_REB_MAX_RT_MS + rand_bound(IDEMIP_DHCP6_REB_MAX_RT_MS),
                                 "the Rebind RT climbed past REB_MAX_RT");
        now += rt;
        tick(work_a, now, 0u);
        rt = due_at_from(work_a, now, now + (8u * IDEMIP_DHCP6_REB_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "the Rebind ended before the valid lifetime");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_REB_MAX_RT_MS, rt,
                                     "the Rebind RT never settled on its sec 7.6 ceiling");
}

// sec 18.2.5 sends the Rebind to no particular server, so the Reply has to be the thing that names one.
// sec 11.1 rules out a two-octet DUID, and a Reply naming no server rebinds nothing.
void test_a_rebind_reply_that_names_no_server_is_refused(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    tick(work_a, 20000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 20000u, 0u);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid2, 2u);
    msg_ia_na(g_cfg_a.iaid, 500u, 800u, g_lease2, 900u, 1000u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a Reply naming no server rebound the client");
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN,
                                         "the lease moved on a Reply the client had to discard");
}

// --- sec 18.2.3 Confirm, sec 18.2.7 Release, sec 18.2.8 Decline -------------

// sec 18.2.3: the Confirm carries the client's IAs with T1, T2 and both lifetimes at 0, no Server
// Identifier per sec 16.5, and the exchange ends at CNF_MAX_RD with the leases kept.
//
// RFC 9915 sec 18.2.3: "The client SHOULD set the T1 and T2 fields in any IA_NA options (see Section 21.4) and the
// preferred- lifetime and valid-lifetime fields in the IA Address options (see Section 21.6) to 0"
// RFC 9915 sec 18.2.3: "the client SHOULD continue to use any leases, using the last known lifetimes for those leases,
// and SHOULD continue to use any other previously obtained configuration parameters."
void test_the_confirm_zeroes_its_times_and_ends_at_cnf_max_rd(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_CONFIRMING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 0u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_CONFIRM, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);

    embed_u16 l = 0u;
    TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l),
                             "sec 16.5 has a server discard a Confirm that includes a Server Identifier");
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_IA_NA, &l);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_UINT32(0u, rd32(d + 4u));
    TEST_ASSERT_EQUAL_UINT32(0u, rd32(d + 8u));
    const embed_u8 *a = d + IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, a, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(0u, rd32(a + IDEMIP_IP6_ADDR_LEN));
    TEST_ASSERT_EQUAL_UINT32(0u, rd32(a + IDEMIP_IP6_ADDR_LEN + 4u));

    tick(work_a, IDEMIP_DHCP6_CNF_MAX_RD_MS, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.3 keeps the leases when the Confirm exchange runs out of time");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN);
}

// sec 18.2.10.3: "When the client only receives one or more Reply messages with the NotOnLink status
// in response to a Confirm message, the client performs DHCP server discovery."
void test_a_not_on_link_confirm_reply_restarts_discovery(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.confirm(work_a);
    tick(work_a, 0u, 0u);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_NOT_ON_LINK);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 18.2.7: the Release names the allocating server, carries the leases being released, and
// sec 18.2.10.2 completes the event "regardless of the Status Code option returned by the server".
void test_the_release_names_the_server_and_the_lease(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.release(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RELEASING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 0u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_RELEASE, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    embed_u16 l = 0u;
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_SERVERID, &l));
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_ELAPSED_TIME, &l));
    const embed_u8 *d = out_opt(IDEMIP_DHCP6_OPT_IA_NA, &l);
    TEST_ASSERT_NOT_NULL(d);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, d + IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN,
                                 IDEMIP_IP6_ADDR_LEN);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.10.2 completes the Release whatever the status code");
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
}

// sec 15 with sec 18.2.7's REL_MAX_RC and sec 18.2.8's DEC_MAX_RC: the exchange fails once the client
// has transmitted the message MRC times.
//
// RFC 9915 sec 18.2.7: "Implementations SHOULD retransmit one or more times but MAY choose to terminate the
// retransmission procedure early."
void test_release_and_decline_stop_at_their_retry_counts(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.release(work_a);
    embed_u32 now = 0u;
    embed_u32 sent = 0u;
    for (embed_u32 step = 0u; step < 20u; step++)
    {
        tick(work_a, now, 0u);
        if (build(work_a) > 0u)
        {
            sent++;
        }
        if (IDEMIP_DHCP6_IO(work_a)->state != IDEMIP_DHCP6_RELEASING)
        {
            break;
        }
        now = due_at_from(work_a, now, now + (64u * IDEMIP_DHCP6_REL_TIMEOUT_MS), 0u);
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP6_REL_MAX_RC, sent);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state);

    to_bound(work_b, &g_cfg_rc, 100u, 200u, 300u, 400u);
    Dhcp6.decline(work_b);
    now = 0u;
    sent = 0u;
    for (embed_u32 step = 0u; step < 20u; step++)
    {
        tick(work_b, now, 0u);
        if (build(work_b) > 0u)
        {
            sent++;
        }
        if (IDEMIP_DHCP6_IO(work_b)->state != IDEMIP_DHCP6_DECLINING)
        {
            break;
        }
        now = due_at_from(work_b, now, now + (64u * IDEMIP_DHCP6_DEC_TIMEOUT_MS), 0u);
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP6_DEC_MAX_RC, sent);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_b)->state);
}

// sec 18.2.3, sec 18.2.7 and sec 18.2.8 each need leases to name, so without one the entry is ERR:
// calling it again cannot produce a lease.
void test_confirm_release_and_decline_refuse_without_a_lease(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    Dhcp6.confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.release(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    Dhcp6.decline(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);

    arm_start(work_b, &g_cfg_b, 0x00112233u);
    Dhcp6.confirm(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_b)->status,
                                  "sec 18.2.3 confirms addresses, and a stateless client holds none");
}

// sec 18.2.10.3: "If the client receives any Reply messages that indicate a status of Success
// (explicit or implicit), the client can use the addresses in the IA and ignore any messages that
// indicate a NotOnLink status." The implicit Success is sec 21.13's, read out of a Reply carrying no
// Status Code at all, and it leaves the client bound to what it already held.
void test_a_confirm_reply_without_not_on_link_keeps_the_lease(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.confirm(work_a);
    tick(work_a, 0u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.10.3 keeps the addresses when the Confirm is answered Success");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(400u, IDEMIP_DHCP6_IO(work_a)->valid_s);
}

// sec 18.2.3: "The first Confirm message from the client on the interface MUST be delayed by a random
// amount of time between 0 and CNF_MAX_DELAY." The draw comes out of the word the tick carries, and a
// word every rotation of which the mask rejects still lands inside the bound.
void test_the_first_confirm_waits_out_its_random_delay(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.confirm(work_a);
    tick(work_a, 0u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP6_IO(work_a)->status,
                                  "sec 18.2.3 sent the first Confirm with no delay at all");
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    embed_u32 d = due_at(work_a, 4u * IDEMIP_DHCP6_CNF_MAX_DELAY_MS, 0u);
    TEST_ASSERT_TRUE_MESSAGE(d > 0u && d <= IDEMIP_DHCP6_CNF_MAX_DELAY_MS,
                             "the first Confirm went out past CNF_MAX_DELAY");
    tick(work_a, d, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_CONFIRM, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
}

// sec 18.2.10.2: "the client considers the Decline event completed, regardless of the Status Code
// option(s) returned by the server", and sec 18.2.8 has it hold the declined address no longer.
void test_a_reply_to_the_decline_completes_it(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.decline(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_DECLINING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 0u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_DECLINE, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state,
                                  "sec 18.2.10.2 completes the Decline whatever the status code");
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
}

// How many options of @p code the built message has, at the top level.
static unsigned out_count(embed_u16 code)
{
    unsigned count = 0u;
    for (embed_word at = IDEMIP_DHCP6_MSG_OFF_OPTIONS; at + IDEMIP_DHCP6_OPT_HDR_LEN <= g_out_len;
         at += opt_span(g_out + at))
    {
        count += (rd16(g_out + at) == code) ? 1u : 0u;
    }
    return count;
}

// The options that RFC 9915 sec 18.2 has in each message of a client. A client with a lease comes to each exchange.
//
// RFC 9915 sec 18.2.1: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.1: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.1: "The client MUST include an Option Request option (ORO) (see Section 21.7) to request the
// SOL_MAX_RT option (see Section 21.24) and any other options the client is interested in receiving."
// RFC 9915 sec 18.2.2: "The client MUST include the identifier of the destination server in a Server Identifier option"
// RFC 9915 sec 18.2.2: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.2: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.2: "The client MUST include an Option Request option (see Section 21.7) to request the SOL_MAX_RT
// option (see Section 21.24) and any other options the client is interested in receiving."
// RFC 9915 sec 18.2.3: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.3: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.4: "The client MUST include a Server Identifier option (see Section 21.3)"
// RFC 9915 sec 18.2.4: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.4: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.6: "The client SHOULD include a Client Identifier option (see Section 21.2) to identify itself to
// the server"
// RFC 9915 sec 18.2.6: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.6: "The client MUST include an Option Request option (see Section 21.7) to request the INF_MAX_RT
// option (see Section 21.25), the Information Refresh Time option (see Section 21.23), and any other options the client
// is interested in receiving."
// RFC 9915 sec 18.2.7: "The client MUST include a Server Identifier option (see Section 21.3)"
// RFC 9915 sec 18.2.7: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.7: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.8: "The client MUST include a Server Identifier option (see Section 21.3)"
// RFC 9915 sec 18.2.8: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.8: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.8: "The addresses to be declined MUST be included in the IAs."
// RFC 9915 sec 21.4: "In a message sent by a client to a server, the T1 and T2 fields SHOULD be set to 0."
// RFC 9915 sec 21.5: "The client SHOULD NOT send this option."
// RFC 9915 sec 21.6: "In a message sent by a client to a server, the preferred-lifetime and valid-lifetime fields
// SHOULD be set to 0."
// RFC 9915 sec 21.7: "A client MUST include an Option Request option in a Solicit, Request, Renew, Rebind, or
// Information-request message to inform the server about options the client wants the server to send to the client."
// RFC 9915 sec 21.7: "The Option Request option MUST NOT include the following option codes:"
// RFC 9915 sec 21.7: "Option codes encapsulated in a container option SHOULD NOT appear in an Option Request option"
// RFC 9915 sec 21.9: "A client MUST include an Elapsed Time option in messages to indicate how long the client has been
// trying to complete a DHCP message exchange."
// RFC 9915 sec 21.23: "A DHCP client MUST request this option in the Option Request option (see Section 21.7) when
// sending Information-request messages."
// RFC 9915 sec 21.23: "A client MUST NOT request this option in the Option Request option in any other messages."
// RFC 9915 sec 21.24: "A DHCP client MUST include the SOL_MAX_RT option code in any Option Request option (see Section
// 21.7) it sends in a Solicit message."
// RFC 9915 sec 21.25: "A DHCP client MUST include the INF_MAX_RT option code in any Option Request option (see Section
// 21.7) it sends in an Information-request message."
// RFC 9915 sec 21.7: "Other top-level option codes MUST appear in the Option Request option or they will not be sent by
// the server."
void test_each_message_has_the_options_of_its_exchange(void)
{
    static const struct
    {
        embed_u8 type;
        embed_bool server;
        embed_bool request;
        embed_bool leased;
    } each[] = {
        {IDEMIP_DHCP6_SOLICIT, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE},
        {IDEMIP_DHCP6_REQUEST, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE},
        {IDEMIP_DHCP6_CONFIRM, EMBED_FALSE, EMBED_FALSE, EMBED_TRUE},
        {IDEMIP_DHCP6_RENEW, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE},
        {IDEMIP_DHCP6_REBIND, EMBED_FALSE, EMBED_TRUE, EMBED_TRUE},
        {IDEMIP_DHCP6_RELEASE, EMBED_TRUE, EMBED_FALSE, EMBED_TRUE},
        {IDEMIP_DHCP6_DECLINE, EMBED_TRUE, EMBED_FALSE, EMBED_TRUE},
        {IDEMIP_DHCP6_INFORMATION_REQUEST, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE},
    };
    // RFC 9915 sec 21.7 has these codes in no Option Request option.
    static const embed_u16 never[] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 11u, 12u, 13u, 14u, 18u, 19u, 20u, 25u, 26u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(each) / EMBED_SIZEOF(each[0]); i++)
    {
        const embed_bool info = (embed_bool)(each[i].type == IDEMIP_DHCP6_INFORMATION_REQUEST);
        const IdemIpDhcp6Cfg *const cfg = info ? &g_cfg_b : &g_cfg_a;
        embed_u32 now = 0u;
        Dhcp6.clear(work_a);
        if (each[i].type == IDEMIP_DHCP6_REQUEST)
        {
            arm_start(work_a, cfg, 0x00ABCDEFu);
            msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
            msg_clientid(cfg);
            msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
            msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
            msg_ia_na(cfg->iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
            feed(work_a);
        }
        else if (each[i].leased)
        {
            to_bound(work_a, cfg, 10u, 20u, 300u, 400u);
        }
        else
        {
            arm_start(work_a, cfg, 0x00ABCDEFu);
        }
        if (each[i].type == IDEMIP_DHCP6_CONFIRM)
        {
            Dhcp6.confirm(work_a);
        }
        if (each[i].type == IDEMIP_DHCP6_RELEASE)
        {
            Dhcp6.release(work_a);
        }
        if (each[i].type == IDEMIP_DHCP6_DECLINE)
        {
            Dhcp6.decline(work_a);
        }
        if (each[i].type == IDEMIP_DHCP6_RENEW || each[i].type == IDEMIP_DHCP6_REBIND)
        {
            now = (each[i].type == IDEMIP_DHCP6_RENEW) ? 10000u : 20000u;
            tick(work_a, 10000u, 0u);
            tick(work_a, now, 0u);
        }
        if (each[i].leased)
        {
            tick(work_a, now, 0u);
        }
        TEST_ASSERT_GREATER_THAN_UINT(0u, build(work_a));
        TEST_ASSERT_EQUAL_HEX8(each[i].type, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);

        embed_u16 len = 0u;
        TEST_ASSERT_EQUAL_UINT(1u, out_count(IDEMIP_DHCP6_OPT_CLIENTID));
        const embed_u8 *data = out_opt(IDEMIP_DHCP6_OPT_CLIENTID, &len);
        TEST_ASSERT_EQUAL_UINT16(cfg->duid_len, len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(cfg->duid, data, cfg->duid_len);
        TEST_ASSERT_EQUAL_UINT(1u, out_count(IDEMIP_DHCP6_OPT_ELAPSED_TIME));
        data = out_opt(IDEMIP_DHCP6_OPT_ELAPSED_TIME, &len);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_ELAPSED_LEN, len);
        TEST_ASSERT_EQUAL_UINT16(0u, rd16(data));
        TEST_ASSERT_EQUAL_UINT(each[i].server ? 1u : 0u, out_count(IDEMIP_DHCP6_OPT_SERVERID));
        if (each[i].server)
        {
            data = out_opt(IDEMIP_DHCP6_OPT_SERVERID, &len);
            TEST_ASSERT_EQUAL_UINT16((embed_u16)EMBED_SIZEOF(g_sduid), len);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(g_sduid, data, EMBED_SIZEOF(g_sduid));
        }

        TEST_ASSERT_EQUAL_UINT(each[i].request ? 1u : 0u, out_count(IDEMIP_DHCP6_OPT_ORO));
        const embed_u8 *const asked = out_opt(IDEMIP_DHCP6_OPT_ORO, &len);
        unsigned solicit_time = 0u;
        unsigned info_time = 0u;
        for (embed_u16 at = 0u; asked != EMBED_NULL && at < len; at = (embed_u16)(at + 2u))
        {
            const embed_u16 code = rd16(asked + at);
            for (embed_word j = 0u; j < EMBED_SIZEOF(never) / EMBED_SIZEOF(never[0]); j++)
            {
                TEST_ASSERT_NOT_EQUAL_UINT16(never[j], code);
            }
            solicit_time += (code == IDEMIP_DHCP6_OPT_SOL_MAX_RT) ? 1u : 0u;
            info_time += (code == IDEMIP_DHCP6_OPT_INF_MAX_RT || code == IDEMIP_DHCP6_OPT_INFO_REFRESH) ? 1u : 0u;
        }
        TEST_ASSERT_EQUAL_UINT((each[i].request && !info) ? 1u : 0u, solicit_time);
        TEST_ASSERT_EQUAL_UINT(info ? 2u : 0u, info_time);

        TEST_ASSERT_EQUAL_UINT(info ? 0u : 1u, out_count(IDEMIP_DHCP6_OPT_IA_NA));
        TEST_ASSERT_EQUAL_UINT(0u, out_count(IDEMIP_DHCP6_OPT_IA_TA));
        data = out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len);
        if (data != EMBED_NULL)
        {
            TEST_ASSERT_EQUAL_UINT32(0u, rd32(data + 4u));
            TEST_ASSERT_EQUAL_UINT32(0u, rd32(data + 8u));
        }
        if (each[i].leased)
        {
            TEST_ASSERT_NOT_NULL(data);
            const embed_u8 *const address = data + IDEMIP_DHCP6_IA_NA_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN;
            TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, address, IDEMIP_IP6_ADDR_LEN);
            TEST_ASSERT_EQUAL_UINT32(0u, rd32(address + IDEMIP_IP6_ADDR_LEN));
            TEST_ASSERT_EQUAL_UINT32(0u, rd32(address + IDEMIP_IP6_ADDR_LEN + 4u));
        }
    }
}

// sec 15 with sec 7.6's CNF_MAX_RT. The Confirm is the one exchange whose ceiling can never bind: a
// tick drawing 0 walks 1, 2 and 4 seconds, which is CNF_MAX_RT on the nose and 7 of the 10 seconds
// CNF_MAX_RD gives the exchange, and the rung that would have to be capped falls outside it.
void test_the_confirm_retransmits_up_to_cnf_max_rt(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.confirm(work_a);
    embed_u32 now = 0u;
    tick(work_a, now, 0u);
    embed_u32 rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_CNF_TIMEOUT_MS), 0u) - now;
    embed_u32 peak = 0u;
    for (embed_u32 step = 0u; step < 3u; step++)
    {
        TEST_ASSERT_TRUE_MESSAGE(rt <= IDEMIP_DHCP6_CNF_MAX_RT_MS + rand_bound(IDEMIP_DHCP6_CNF_MAX_RT_MS),
                                 "the Confirm RT climbed past CNF_MAX_RT");
        peak = (rt > peak) ? rt : peak;
        now += rt;
        tick(work_a, now, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_CONFIRMING, IDEMIP_DHCP6_IO(work_a)->state,
                                      "the Confirm ended before CNF_MAX_RD");
        rt = due_at_from(work_a, now, now + (8u * IDEMIP_DHCP6_CNF_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_CNF_MAX_RT_MS, peak, "the Confirm RT never reached CNF_MAX_RT");
    TEST_ASSERT_TRUE_MESSAGE(now < IDEMIP_DHCP6_CNF_MAX_RD_MS, "the Confirm ran past CNF_MAX_RD");
}

// --- RFC 3646 and sec 21.23, the stateless configuration --------------------

// RFC 3646 sec 3: the DNS Recursive Name Server option lists one 16-octet address per server, in the
// caller's own message octets, and its option-len "must be a multiple of 16".
//
// RFC 8504 sec 8.1: "If an IPv6 node implements DHCP, it MUST implement the DNS options [RFC3646] as most deployments
// will expect that these options are available."
void test_the_dns_servers_option_is_read_out_of_the_message(void)
{
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    embed_u8 *dns = msg_opt(IDEMIP_DHCP6_OPT_DNS_SERVERS, 2u * IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dns, .at = g_lease, .size = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dns + IDEMIP_IP6_ADDR_LEN, .at = g_lease2, .size = IDEMIP_IP6_ADDR_LEN);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_DHCP6_IO(work_b)->dns_count);
    TEST_ASSERT_EQUAL_PTR_MESSAGE(dns, IDEMIP_DHCP6_IO(work_b)->dns, "the servers are read where the caller left them");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_b)->dns, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease2, IDEMIP_DHCP6_IO(work_b)->dns + IDEMIP_IP6_ADDR_LEN, IDEMIP_IP6_ADDR_LEN);
}

// Each list is in a Reply of its own. The names stay where the caller has the message.
//
// RFC 3646 sec 4: "searchlist The specification of the list of domain names in the Domain Search List."
// RFC 7084 sec 4.2: "The IPv6 CE router SHOULD be able to support the DNS Search List (DNSSL) option as specified in
// [RFC3646]."
void test_the_search_list_is_read_out_of_the_message(void)
{
    static const embed_u8 two[] = {3u, 'l', 'a', 'n', 0u, 1u, 'a', 1u, 'b', 0u};
    static const embed_u8 cut[] = {3u, 'l', 'a', 'n'};
    static const embed_u8 root[] = {3u, 'l', 'a', 'n', 0u, 0u};
    static const embed_u8 pointer[] = {0xC0u, 0x04u, 0u};
    const struct
    {
        const embed_u8 *names;
        embed_u16 len;
        embed_bool ok;
    } list[] = {{two, EMBED_SIZEOF(two), EMBED_TRUE},          {two, 5u, EMBED_TRUE},
                {cut, EMBED_SIZEOF(cut), EMBED_FALSE},         {root, EMBED_SIZEOF(root), EMBED_FALSE},
                {pointer, EMBED_SIZEOF(pointer), EMBED_FALSE}, {two, 0u, EMBED_FALSE}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(list) / EMBED_SIZEOF(list[0]); i++)
    {
        arm_start(work_b, &g_cfg_b, 0x00112233u);
        build(work_b);
        msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
        msg_clientid(&g_cfg_b);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        embed_u8 *const at = msg_opt(IDEMIP_DHCP6_OPT_DOMAIN_LIST, list[i].len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at, .src = list[i].names, .bytes = list[i].len);
        feed(work_b);
        const Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_b);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        TEST_ASSERT_EQUAL_UINT16(list[i].ok ? list[i].len : 0u, io->search_len);
        TEST_ASSERT_EQUAL_PTR(list[i].ok ? at : EMBED_NULL, io->search);
    }
    // The next message has none.
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_DOMAIN_LIST, EMBED_SIZEOF(two)), .src = two,
               .bytes = EMBED_SIZEOF(two));
    feed(work_b);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(two), IDEMIP_DHCP6_IO(work_b)->search_len);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_b)->status);
    TEST_ASSERT_NULL(IDEMIP_DHCP6_IO(work_b)->search);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DHCP6_IO(work_b)->search_len);
}

// RFC 6334 sec 3 has the example "aftr.example.com.", of 18 octets, and the conditions of a good option. A client that
// is no B4 element neither asks for the option nor reads it.
//
// RFC 6334 sec 5: "A client that supports the B4 functionality of DS-Lite (defined in [RFC6333]) and conforms to this
// specification MUST include OPTION_AFTR_NAME on its OPTION_ORO."
// RFC 6334 sec 5: "If the client receives the AFTR-Name option, it MUST verify the option contents as described in
// Section 3."
// RFC 6334 sec 5: "If the B4 system receives more than one AFTR-Name option, it MUST use only the first instance of
// that option." RFC 6334 sec 5: "If the AFTR-Name option contains more than one FQDN, as distinguished by the presence
// of multiple root labels, the B4 system MUST use only the first FQDN listed in the configuration."
// RFC 6334 sec 3: "The AFTR-Name option SHOULD NOT appear in any DHCPv6 messages other than the following: Solicit,
// Advertise, Request, Renew, Rebind, Information-Request, and Reply." The client asks for it, and it sends no name.
void test_the_name_of_the_aftr_is_read_out_of_the_message(void)
{
#if IDEMIP_RUNS_DSLITE
    static const embed_u8 name[] = {4u,  'a', 'f', 't', 'r', 7u, 'e', 'x', 'a', 'm', 'p', 'l',
                                    'e', 3u,  'c', 'o', 'm', 0u, 3u,  't', 'w', 'o', 0u};
    static const embed_u8 shortest[] = {2u, 'a', 'b', 0u};
    static const embed_u8 root[] = {0u, 3u, 't', 'w', 'o', 0u};
    static const embed_u8 pointer[] = {0xC0u, 0x04u, 0u, 0u};
    const struct
    {
        const embed_u8 *octets;
        embed_u16 len;
        embed_u8 got;
    } list[] = {{name, 18u, 18u},
                {name, EMBED_SIZEOF(name), 18u},
                {name, 17u, 0u},
                {shortest, 4u, 4u},
                {shortest + 1u, 3u, 0u},
                {root, EMBED_SIZEOF(root), 0u},
                {pointer, EMBED_SIZEOF(pointer), 0u}};
    for (unsigned on = 0u; on < 2u; on++)
    {
        IdemIpDhcp6Cfg cfg = g_cfg_b;
        cfg.dslite = (embed_bool)(on != 0u);
        IDEMIP_DHCP6_IO(work_b)->bind_args.cfg = &cfg;
        for (embed_word i = 0u; i < EMBED_SIZEOF(list) / EMBED_SIZEOF(list[0]); i++)
        {
            arm_start(work_b, &cfg, 0x00112233u);
            build(work_b);
            embed_u16 l = 0u;
            const embed_u8 *const codes = out_opt(IDEMIP_DHCP6_OPT_ORO, &l);
            embed_bool asks = EMBED_FALSE;
            for (embed_u16 k = 0u; k < l; k = (embed_u16)(k + 2u))
            {
                asks = (embed_bool)(asks || rd16(codes + k) == 64u);
            }
            TEST_ASSERT_EQUAL_INT(on, asks);
            TEST_ASSERT_NULL(out_opt(IDEMIP_DHCP6_OPT_AFTR_NAME, &l));
            msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
            msg_clientid(&cfg);
            msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
            embed_u8 *const at = msg_opt(IDEMIP_DHCP6_OPT_AFTR_NAME, list[i].len);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at, .src = list[i].octets, .bytes = list[i].len);
            // A second option has a good name, and it does not count.
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_AFTR_NAME, 4u), .src = shortest,
                       .bytes = 4u);
            feed(work_b);
            const Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_b);
            const embed_u8 want = (on != 0u) ? list[i].got : 0u;
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
            TEST_ASSERT_EQUAL_UINT8(want, io->aftr_len);
            TEST_ASSERT_EQUAL_PTR((want != 0u) ? at : EMBED_NULL, io->aftr);
        }
    }
    // The next message that is refused has none.
    feed(work_b);
    TEST_ASSERT_NULL(IDEMIP_DHCP6_IO(work_b)->aftr);
#else
    TEST_IGNORE_MESSAGE("the build has no DS-Lite");
#endif
}

// RFC 3646 sec 3: an option-len that is not a multiple of 16 carries no whole address.
void test_a_dns_servers_option_of_a_ragged_length_is_ignored(void)
{
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_DNS_SERVERS, IDEMIP_IP6_ADDR_LEN - 1u),
               .at = g_lease, .size = IDEMIP_IP6_ADDR_LEN - 1u);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DHCP6_IO(work_b)->dns_count);
    TEST_ASSERT_NULL(IDEMIP_DHCP6_IO(work_b)->dns);
}

// --- RFC 5908, the NTP server option ------------------------------------------

static const embed_u8 g_ntp_mc[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01};
static const embed_u8 g_ntp_name[] = {4u, 't', 'i', 'm', 'e', 7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0u};

// One OPTION_NTP_SERVER whose suboptions are @p subs, @p len octets of them.
static void msg_ntp(const embed_u8 *subs, embed_u16 len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_NTP_SERVER, len), .at = subs, .size = len);
}

// One suboption at @p out: the sec 21.1 header, then @p len octets of @p data. Returns the octets written.
static embed_u16 ntp_sub(embed_u8 *out, embed_u16 code, const embed_u8 *data, embed_u16 len)
{
    put16(out, code);
    put16(out + 2u, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + IDEMIP_DHCP6_OPT_HDR_LEN, .at = data, .size = len);
    return (embed_u16)(IDEMIP_DHCP6_OPT_HDR_LEN + len);
}

// The Reply to the stateless client's Information-request, with what the case put after the two
// identifiers.
static void info_reply_begin(void)
{
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
}

// RFC 5908 sec 4: "This option can appear multiple times in a DHCPv6 message. Each instance of this
// option is to be considered by the NTP client or SNTP client as a server to include in its
// configuration." Sec 4.1, sec 4.2 and sec 4.3 give the three kinds, and each stays in the caller's
// octets.
void test_each_ntp_server_option_gives_one_time_source(void)
{
    embed_u8 sub[64];
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    info_reply_begin();
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_ADDR, g_lease, IDEMIP_IP6_ADDR_LEN));
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_MC_ADDR, g_ntp_mc, IDEMIP_IP6_ADDR_LEN));
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_FQDN, g_ntp_name, (embed_u16)EMBED_SIZEOF(g_ntp_name)));
    feed(work_b);

    const Dhcp6Io *io = IDEMIP_DHCP6_IO(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8(3u, io->ntp_count);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_NTP_SRV_ADDR, io->ntp[0].kind);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_IP6_ADDR_LEN, io->ntp[0].len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, io->ntp[0].at, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_NTP_MC_ADDR, io->ntp[1].kind);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_ntp_mc, io->ntp[1].at, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_NTP_SRV_FQDN, io->ntp[2].kind);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(g_ntp_name), io->ntp[2].len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_ntp_name, io->ntp[2].at, EMBED_SIZEOF(g_ntp_name));
    TEST_ASSERT_TRUE_MESSAGE(io->ntp[2].at > g_msg && io->ntp[2].at < (g_msg + EMBED_SIZEOF(g_msg)),
                             "the time source was copied out of the caller's octets");
}

// RFC 5908 sec 4: "This option MUST include one, and only one, time source suboption." An instance
// with none or with two gives no source, and a suboption of another code is not a time source.
// Sec 4.1 and sec 4.2 give the two addresses 16 octets, and sec 4.1's is unicast and sec 4.2's a
// multicast group. A name has at least one octet and at most the 255 of RFC 1035 sec 3.1.
void test_an_ntp_server_option_without_exactly_one_valid_source_is_ignored(void)
{
    embed_u8 sub[64];
    embed_u16 n = 0u;
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    info_reply_begin();

    // Two sources in one instance.
    n = ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_ADDR, g_lease, IDEMIP_IP6_ADDR_LEN);
    n = (embed_u16)(n + ntp_sub(sub + n, IDEMIP_DHCP6_NTP_SRV_ADDR, g_lease2, IDEMIP_IP6_ADDR_LEN));
    msg_ntp(sub, n);
    // No source: only a suboption code RFC 5908 does not define.
    msg_ntp(sub, ntp_sub(sub, 9u, g_lease, IDEMIP_IP6_ADDR_LEN));
    // A unicast address that is short, and one that is a multicast group.
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_ADDR, g_lease, IDEMIP_IP6_ADDR_LEN - 1u));
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_ADDR, g_ntp_mc, IDEMIP_IP6_ADDR_LEN));
    // A multicast suboption that holds a unicast address.
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_MC_ADDR, g_lease, IDEMIP_IP6_ADDR_LEN));
    // An empty name.
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_FQDN, g_ntp_name, 0u));
    // A suboption whose length runs past its option.
    put16(sub, IDEMIP_DHCP6_NTP_SRV_ADDR);
    put16(sub + 2u, IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_IP6_ADDR_LEN);
    msg_ntp(sub, IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_IP6_ADDR_LEN);
    // A valid source beside an unknown suboption, which is the one source the Reply gives.
    n = ntp_sub(sub, 9u, g_lease2, 2u);
    n = (embed_u16)(n + ntp_sub(sub + n, IDEMIP_DHCP6_NTP_SRV_ADDR, g_lease2, IDEMIP_IP6_ADDR_LEN));
    msg_ntp(sub, n);
    feed(work_b);

    const Dhcp6Io *io = IDEMIP_DHCP6_IO(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, io->ntp_count, "an instance without exactly one valid source gave one");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease2, io->ntp[0].at, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_NULL_MESSAGE(io->ntp[1].at, "a source past the count was left in the operand block");
}

// RFC 9915 sec 10: "The message compression scheme in Section 4.1.4 of [RFC1035] MUST NOT be used." A name is one list
// of labels, and the label of no octets ends it.
//
// RFC 5908 sec 4.3: "This field MUST be encoded as described in [RFC3315], Section 8."
void test_an_ntp_server_name_that_is_malformed_is_ignored(void)
{
    static const struct
    {
        embed_u8 octet[8];
        embed_u8 len;
        embed_bool good;
    } name[] = {
        {{3u, 'n', 't', 'p', 0u}, 5u, EMBED_TRUE},
        {{1u, 'a', 2u, 'b', 'c', 0u}, 6u, EMBED_TRUE},
        {{3u, 'n', 't', 'p', 0xC0u, 4u}, 6u, EMBED_FALSE},
        {{0xC0u, 0u}, 2u, EMBED_FALSE},
        {{1u, 'a', 0xC0u}, 3u, EMBED_FALSE},
        {{64u, 'a', 0u}, 3u, EMBED_FALSE},
        {{3u, 'n', 't', 'p'}, 4u, EMBED_FALSE},
        {{3u, 'n', 't'}, 3u, EMBED_FALSE},
        {{1u, 'a', 0u, 1u, 'b', 0u}, 6u, EMBED_FALSE},
        {{0u}, 1u, EMBED_FALSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(name) / EMBED_SIZEOF(name[0]); i++)
    {
        embed_u8 subs[16];
        Dhcp6.clear(work_b);
        arm_start(work_b, &g_cfg_b, 0x00112233u);
        build(work_b);
        info_reply_begin();
        msg_ntp(subs, ntp_sub(subs, IDEMIP_DHCP6_NTP_SRV_FQDN, name[i].octet, name[i].len));
        feed(work_b);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);
        TEST_ASSERT_EQUAL_UINT8(name[i].good ? 1u : 0u, IDEMIP_DHCP6_IO(work_b)->ntp_count);
    }
}

// RFC 1035 sec 3.1 limits a whole name to 255 octets, so a longer name gives no source, and a name
// of exactly 255 octets gives one.
void test_an_ntp_server_name_past_255_octets_is_ignored(void)
{
    static embed_u8 long_name[IDEMIP_DHCP6_NTP_FQDN_MAX + 1u];
    static embed_u8 sub[IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_DHCP6_NTP_FQDN_MAX + 1u];
    // Three labels of 63 octets, then one of 62 octets, and the root: 256 octets.
    long_name[0] = 63u;
    long_name[64] = 63u;
    long_name[128] = 63u;
    long_name[192] = 62u;
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    info_reply_begin();
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_FQDN, long_name, (embed_u16)EMBED_SIZEOF(long_name)));
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DHCP6_IO(work_b)->ntp_count);

    Dhcp6.clear(work_b);
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    info_reply_begin();
    long_name[192] = 61u;
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_FQDN, long_name, IDEMIP_DHCP6_NTP_FQDN_MAX));
    feed(work_b);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_DHCP6_IO(work_b)->ntp_count);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_NTP_FQDN_MAX, IDEMIP_DHCP6_IO(work_b)->ntp[0].len);
}

// IDEMIP_DHCP6_NTP_MAX bounds the sources one Reply reports, and the first ones are the ones kept.
void test_the_ntp_sources_stop_at_their_bound(void)
{
    embed_u8 sub[32];
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    info_reply_begin();
    for (embed_u8 i = 0u; i <= IDEMIP_DHCP6_NTP_MAX; i++)
    {
        embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = addr, .at = g_lease, .size = IDEMIP_IP6_ADDR_LEN);
        addr[IDEMIP_IP6_ADDR_LEN - 1u] = i;
        msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_ADDR, addr, IDEMIP_IP6_ADDR_LEN));
    }
    feed(work_b);
    const Dhcp6Io *io = IDEMIP_DHCP6_IO(work_b);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_NTP_MAX, io->ntp_count);
    for (embed_u8 i = 0u; i < IDEMIP_DHCP6_NTP_MAX; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(i, io->ntp[i].at[IDEMIP_IP6_ADDR_LEN - 1u]);
    }
}

// A stateful client asks for the name servers and the time sources in its Request, so the Reply that
// assigns its lease gives them. The next message that does not carry them drops them.
void test_the_reply_that_binds_a_lease_gives_its_configuration(void)
{
    embed_u8 sub[32];
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    tick(work_a, 0u, 0u);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 50u, 80u, g_lease, 100u, 200u, 0, 0u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_DNS_SERVERS, IDEMIP_IP6_ADDR_LEN),
               .at = g_lease2, .size = IDEMIP_IP6_ADDR_LEN);
    msg_ntp(sub, ntp_sub(sub, IDEMIP_DHCP6_NTP_SRV_ADDR, g_lease2, IDEMIP_IP6_ADDR_LEN));
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IDEMIP_DHCP6_IO(work_a)->dns_count,
                                    "a stateful Reply's name servers were dropped");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IDEMIP_DHCP6_IO(work_a)->ntp_count,
                                    "a stateful Reply's time source was dropped");

    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DHCP6_IO(work_a)->dns_count);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DHCP6_IO(work_a)->ntp_count);
    TEST_ASSERT_NULL(IDEMIP_DHCP6_IO(work_a)->ntp[0].at);
}

// sec 21.23: the refresh time schedules the next Information-request, an absent option means
// IRT_DEFAULT, and "The option value MUST NOT be smaller than IRT_MINIMUM".
//
// RFC 9915 sec 21.23: "If the Reply to an Information-request message does not contain this option, the client MUST
// behave as if the option with the value IRT_DEFAULT was provided."
// RFC 9915 sec 21.23: "A client MUST use the refresh time IRT_MINIMUM if it receives the option with a value less than
// IRT_MINIMUM."
// RFC 7084 sec 4.2: "The IPv6 CE router SHOULD implement the Information Refresh Time option and associated client
// behavior"
void test_the_information_refresh_time_schedules_the_next_request(void)
{
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_IRT_DEFAULT_S, IDEMIP_DHCP6_IO(work_b)->t1_s,
                                     "an absent Information Refresh Time option must read as IRT_DEFAULT");

    Dhcp6.clear(work_b);
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_INFO_REFRESH, IDEMIP_DHCP6_INFO_REFRESH_LEN), 100u);
    feed(work_b);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_IRT_MINIMUM_S, IDEMIP_DHCP6_IO(work_b)->t1_s,
                                     "a refresh time under IRT_MINIMUM was taken as sent");

    tick(work_b, (IDEMIP_DHCP6_IRT_MINIMUM_S * 1000u) - 1u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state);
    tick(work_b, IDEMIP_DHCP6_IRT_MINIMUM_S * 1000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state,
                                  "the sec 21.23 refresh did not start another Information-request");
}

// sec 21.25: an INF_MAX_RT override outside 60 through 86400 is ignored, and one inside it is taken.
//
// RFC 9915 sec 21.25: "MUST be in this range: 60 <= 'value' <= 86400 (1 day)."
// RFC 9915 sec 21.25: "A DHCP client MUST ignore any INF_MAX_RT option values that are less than 60 or more than
// 86400."
// RFC 9915 sec 21.25: "the client MUST set its internal INF_MAX_RT parameter to the value contained in the INF_MAX_RT
// option."
void test_inf_max_rt_is_taken_only_inside_its_range(void)
{
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_INF_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), IDEMIP_DHCP6_MAX_RT_MAX_S + 1u);
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_UNSPEC_FAIL);
    feed(work_b);

    embed_u32 now = 0u;
    embed_u32 rt = due_at(work_b, 4u * IDEMIP_DHCP6_INF_TIMEOUT_MS, 0u) - now;
    for (embed_u32 step = 0u; step < 14u; step++)
    {
        now += rt;
        tick(work_b, now, 0u);
        rt = due_at_from(work_b, now, now + (4u * IDEMIP_DHCP6_INF_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_TRUE_MESSAGE(rt <= IDEMIP_DHCP6_INF_MAX_RT_MS + rand_bound(IDEMIP_DHCP6_INF_MAX_RT_MS),
                             "an INF_MAX_RT past sec 21.25's ceiling of 86400 was applied");
    TEST_ASSERT_TRUE_MESSAGE(rt >= IDEMIP_DHCP6_INF_MAX_RT_MS - rand_bound(IDEMIP_DHCP6_INF_MAX_RT_MS),
                             "RT settled under the sec 7.6 INF_MAX_RT default");

    // The least value of the range is taken, and the next interval is no longer than it.
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_INF_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), IDEMIP_DHCP6_MAX_RT_MIN_S);
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_UNSPEC_FAIL);
    feed(work_b);
    now += rt;
    tick(work_b, now, 0u);
    rt = due_at_from(work_b, now, now + (4u * IDEMIP_DHCP6_INF_MAX_RT_MS), 0u) - now;
    const embed_u32 least = IDEMIP_DHCP6_MAX_RT_MIN_S * 1000u;
    TEST_ASSERT_TRUE_MESSAGE(rt <= least + rand_bound(least), "an INF_MAX_RT inside its range was not taken");
}

// A DUID with a type that RFC 9915 sec 11 does not have. The Request has it as the server gave it.
//
// RFC 9915 sec 11: "Clients and servers MUST NOT restrict DUIDs to the types defined in this document"
void test_a_server_identifier_of_another_type_is_taken(void)
{
    static const embed_u8 other[5] = {0x7Au, 0xBCu, 0x01u, 0x02u, 0x03u};
    embed_u16 len = 0u;
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(other, (embed_u16)EMBED_SIZEOF(other));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 0u, 0u);
    build(work_a);
    const embed_u8 *const named = out_opt(IDEMIP_DHCP6_OPT_SERVERID, &len);
    TEST_ASSERT_NOT_NULL(named);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(other), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(other, named, EMBED_SIZEOF(other));
}

// RFC 9915 sec 18.2.10 has the option read in a Reply that says that the server failed.
//
// RFC 9915 sec 18.2.10: "even if the message contains a Status Code option indicating a failure."
void test_a_reply_that_fails_gives_its_max_rt(void)
{
    const embed_u32 least_ms = IDEMIP_DHCP6_MAX_RT_MIN_S * 1000u;
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_INF_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), IDEMIP_DHCP6_MAX_RT_MIN_S);
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_UNSPEC_FAIL);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state);
    embed_u32 now = 0u;
    embed_u32 rt = due_at(work_b, 4u * IDEMIP_DHCP6_INF_TIMEOUT_MS, 0u);
    for (embed_u32 step = 0u; step < 14u; step++)
    {
        now += rt;
        tick(work_b, now, 0u);
        rt = due_at_from(work_b, now, now + (4u * IDEMIP_DHCP6_INF_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_UINT32_WITHIN(rand_bound(least_ms), least_ms, rt);
}

// RFC 9915 sec 18.2.6 and sec 21.23: the first message has a random delay, and so has the first one of each refresh.
//
// RFC 9915 sec 18.2.6: "The first Information-request message from the client on the interface MUST be delayed by a
// random amount of time between 0 and INF_MAX_DELAY."
// RFC 9915 sec 21.23: "it SHOULD try to update its configuration data by sending an Information- request as specified
// in Section 18.2.6, except that the client MUST delay sending the first Information-request by a random amount of time
// between 0 and INF_MAX_DELAY."
void test_the_first_information_request_waits_for_a_random_time(void)
{
    bind_ok(work_b, &g_cfg_b);
    IDEMIP_DHCP6_IO(work_b)->start_args = (Dhcp6StartArgs){.xid = 1u, .rand = 0xFFFFFFFFu};
    Dhcp6.start(work_b);
    embed_u32 due = due_at(work_b, 4u * IDEMIP_DHCP6_INF_MAX_DELAY_MS, 0u);
    TEST_ASSERT_GREATER_THAN_UINT32(0u, due);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_DHCP6_INF_MAX_DELAY_MS, due);
    tick(work_b, due, 0u);
    TEST_ASSERT_GREATER_THAN_UINT(0u, build(work_b));
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 1u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state);
    const embed_u32 again = due + (IDEMIP_DHCP6_IRT_DEFAULT_S * 1000u);
    tick(work_b, again, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state);
    tick(work_b, again, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_UINT(0u, build(work_b));
    due = due_at_from(work_b, again, again + (4u * IDEMIP_DHCP6_INF_MAX_DELAY_MS), 0u) - again;
    TEST_ASSERT_GREATER_THAN_UINT32(0u, due);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_DHCP6_INF_MAX_DELAY_MS, due);
}

// RFC 9915 sec 21 has each instance of an option as one of its own. The Server Unicast option of sec 21.12 has no use.
//
// RFC 9915 sec 21: "each instance is considered separate and the data areas of the options MUST NOT be concatenated or
// otherwise combined."
// RFC 9915 sec 21.12: "When any entity receives the Server Unicast option, the option SHOULD be ignored and the message
// processing should continue as usual."
void test_an_option_that_comes_twice_is_not_put_together(void)
{
    static const embed_u16 obsolete = 12u;
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg_opt(obsolete, IDEMIP_IP6_ADDR_LEN), .src = g_src,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_DNS_SERVERS, IDEMIP_IP6_ADDR_LEN), .src = g_lease,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_DNS_SERVERS, IDEMIP_IP6_ADDR_LEN),
               .src = g_lease2, .bytes = IDEMIP_IP6_ADDR_LEN);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_DHCP6_IO(work_b)->dns_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_b)->dns, IDEMIP_IP6_ADDR_LEN);
}

// sec 21.23: an Information Refresh Time of 0xffffffff is infinity, and sec 7.7 has the client holding
// one never come back for the configuration.
void test_an_infinite_information_refresh_time_never_asks_again(void)
{
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    build(work_b);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_INFO_REFRESH, IDEMIP_DHCP6_INFO_REFRESH_LEN), IDEMIP_DHCP6_INFINITY);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_IO(work_b)->t1_s);
    tick(work_b, 0xF0000000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state,
                                  "an infinite refresh time started another Information-request");
}

// --- the borrow is the instance ---------------------------------------------

// Two clients on two borrows run different exchanges at the same time and share not one byte.
//
// RFC 9915 sec 14.1: "the limit MUST be enforced on a per-interface basis."
void test_two_clients_run_independent_exchanges(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state);

    build(work_a);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_SOLICIT, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    build(work_b);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_INFORMATION_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state,
                                  "one client's Advertise moved the other client");
    TEST_ASSERT_EQUAL_HEX32(0x00112233u, IDEMIP_DHCP6_IO(work_b)->xid);
}

// stop ends the running exchange and gives up the lease without a message.
void test_stop_ends_the_exchange_and_drops_the_lease(void)
{
    to_bound(work_a, &g_cfg_a, 100u, 200u, 300u, 400u);
    Dhcp6.stop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP6_IO(work_a)->valid_s);
    for (embed_u32 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[i]);
    }
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP6_IO(work_a)->status);
    tick(work_a, 1000000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state);
}

// start belongs to an idle client. A second one while an exchange runs is ERR, since repeating it
// cannot make the running exchange go away.
void test_start_refuses_a_running_client(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    IDEMIP_DHCP6_IO(work_a)->start_args.xid = 0x00000011u;
    Dhcp6.start(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0x00ABCDEFu, IDEMIP_DHCP6_IO(work_a)->xid);
    Dhcp6.stop(work_a);
    Dhcp6.start(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0x00000011u, IDEMIP_DHCP6_IO(work_a)->xid);
}

// A message shorter than the sec 8 fixed header is not a message, and a null one is not either.
void test_a_short_or_absent_message_is_refused(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    IDEMIP_DHCP6_IO(work_a)->input_args.msg = g_msg;
    IDEMIP_DHCP6_IO(work_a)->input_args.src = g_src;
    IDEMIP_DHCP6_IO(work_a)->input_args.len = IDEMIP_DHCP6_FIXED_LEN - 1u;
    Dhcp6.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);

    IDEMIP_DHCP6_IO(work_a)->input_args.msg = EMBED_NULL;
    IDEMIP_DHCP6_IO(work_a)->input_args.len = 64u;
    Dhcp6.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);

    IDEMIP_DHCP6_IO(work_a)->input_args.msg = g_msg;
    IDEMIP_DHCP6_IO(work_a)->input_args.src = EMBED_NULL;
    Dhcp6.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}

// --- what an exchange does not answer -----------------------------------------

// sec 16.10 has a client "discard any received Reply message" where "the \"transaction-id\" field in
// the message does not match the value used in the original message". Outside an exchange there is no
// original message to match: a client that has started nothing and a client whose lease is in hand
// both have none outstanding, so a Reply carrying any transaction-id at all is not for them.
void test_a_reply_outside_an_exchange_answers_nothing(void)
{
    // Before a start, with the client idle.
    bind_ok(work_a, &g_cfg_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 10u, 20u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status,
                                  "a Reply was taken by a client that had asked nothing");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state);

    // And once the lease is in hand, with the exchange that got it finished.
    to_bound(work_b, &g_cfg_a, 10u, 20u, 300u, 400u);
    const embed_u32 held = IDEMIP_DHCP6_IO(work_b)->xid;
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, held);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid2, (embed_u16)EMBED_SIZEOF(g_sduid2));
    msg_ia_na(g_cfg_a.iaid, 1u, 2u, g_lease2, 3u, 4u, 0, 0u);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_b)->status,
                                  "a Reply was taken by a client that was not in an exchange");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_lease, IDEMIP_DHCP6_IO(work_b)->addr, IDEMIP_IP6_ADDR_LEN,
                                         "the lease in hand was replaced from outside an exchange");
}

// sec 18.2.1: "The message exchange is not terminated by the receipt of an Advertise before the first
// RT has elapsed. Rather, the client collects valid Advertise messages until the first RT has
// elapsed." Before that an Advertise under the top preference is collected and the solicitation goes
// on, which is what gives a slower server with a better offer its chance; once the retransmissions
// have started, the first Advertise to arrive ends them whatever preference it carries.
void test_an_advertise_under_the_top_preference_waits_for_the_first_retransmission(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);

    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(10u);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "the first Advertise ended the solicitation before the first RT was out");

    // A second client, left to retransmit because nothing answered its first Solicit at all.
    arm(work_b, WORK_B_BYTES);
    arm_start(work_b, &g_cfg_a, 0x00ABCDEFu);
    build(work_b);
    const embed_u32 due = due_at_from(work_b, 0u, 4u * IDEMIP_DHCP6_SOL_MAX_RT_MS, 0u);
    tick(work_b, due, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);
    build(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_b)->state);

    // The same Advertise, arriving now, ends the retransmissions where it did not end the first RT.
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(10u);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state,
                                  "an Advertise past the first RT did not end the retransmissions");
}

// sec 11.1: "The length of the DUID (not including the type code) is at least 1 octet and at most 128
// octets." One longer than that is one this client cannot record, so the message carrying it is not
// taken - and sec 16.10 requires that "the contents of the Client Identifier option MUST match the
// DUID of the client", so one of another length is a message for somebody else.
void test_an_identifier_this_client_cannot_hold_or_does_not_own_is_refused(void)
{
    arm_start(work_a, &g_cfg_rc, 0x00ABCDEFu);
    build(work_a);

    // A Reply with Rapid Commit, whose Server Identifier is one octet past the bound.
    static embed_u8 huge[IDEMIP_DHCP6_DUID_MAX + 1u];
    fill_bytes(huge, 0xAB, EMBED_SIZEOF(huge));
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&g_cfg_rc);
    msg_serverid(huge, (embed_u16)EMBED_SIZEOF(huge));
    (void)msg_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, 0u);
    msg_ia_na(g_cfg_rc.iaid, 10u, 20u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a server identifier too long to record was recorded");

    // The same exchange, with a Client Identifier of another length: not this client's DUID.
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    (void)msg_opt(IDEMIP_DHCP6_OPT_CLIENTID, (embed_u16)(g_cfg_rc.duid_len + 1u));
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    (void)msg_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, 0u);
    msg_ia_na(g_cfg_rc.iaid, 10u, 20u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a Reply naming another client's DUID was taken");
}

// The value of an earlier Solicit is no value of a later one, so a server that gives another one then is taken.
void test_a_new_solicit_has_the_value_of_its_own_advertise(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    embed_u32 now = 0u;
    for (unsigned turn = 0u; turn < 2u; turn++)
    {
        // The first Solicit ends with a Request that no server answers, and the client then looks for a server again.
        msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, IDEMIP_DHCP6_IO(work_a)->xid);
        msg_clientid(&g_cfg_a);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        put32(msg_opt(IDEMIP_DHCP6_OPT_SOL_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), (turn == 0u) ? 60u : 120u);
        if (turn == 0u)
        {
            msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
            msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
        }
        feed(work_a);
        for (embed_u32 step = 0u; step < 40u && turn == 0u; step++)
        {
            tick(work_a, now, 0u);
            (void)build(work_a);
            if (IDEMIP_DHCP6_IO(work_a)->state != IDEMIP_DHCP6_REQUESTING)
            {
                break;
            }
            now = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_REQ_MAX_RT_MS), 0u);
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
        if (turn == 0u)
        {
            tick(work_a, now, 0u);
            (void)build(work_a);
        }
    }
    embed_u32 rt = 0u;
    for (embed_u32 step = 0u; step < 14u; step++)
    {
        rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_SOL_MAX_RT_MS), 0u) - now;
        now += rt;
        tick(work_a, now, 0u);
    }
    TEST_ASSERT_UINT32_WITHIN(rand_bound(120000u), 120000u, rt);
}

// sec 18.2.9: "A client SHOULD only update its SOL_MAX_RT and INF_MAX_RT values if all received
// Advertise messages that contained the corresponding option specified the same value". Two servers
// answering one Solicit with the same value are that agreement, and the value they agreed on is the
// one the exchange retransmits at: the second Advertise repeating it is not a disagreement.
void test_two_advertises_agreeing_on_sol_max_rt_take_the_value_they_agreed_on(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    const embed_u32 agreed = 2u * IDEMIP_DHCP6_MAX_RT_MIN_S;
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
        msg_clientid(&g_cfg_a);
        msg_serverid((i == 0u) ? g_sduid : g_sduid2, (embed_u16)EMBED_SIZEOF(g_sduid));
        put32(msg_opt(IDEMIP_DHCP6_OPT_SOL_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), agreed);
        msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 0, 0u);
        feed(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state,
                                      "an Advertise with no address ended the Solicit");
    }

    embed_u32 now = 0u;
    embed_u32 rt = due_at(work_a, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u) - now;
    for (embed_u32 step = 0u; step < 12u; step++)
    {
        now += rt;
        tick(work_a, now, 0u);
        rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_SOL_MAX_RT_MS), 0u) - now;
    }
    TEST_ASSERT_TRUE_MESSAGE(rt <= (agreed * 1000u) + rand_bound(agreed * 1000u),
                             "the value both Advertises named was not the one the exchange settled at");
}

// sec 15: RT for the first transmission is "IRT + RAND*IRT", and sec 18.2.1 makes that first RT
// "strictly greater than IRT by choosing RAND to be strictly greater than 0". A draw that lands on
// zero still has to leave the interval past IRT, so it takes the smallest step there is.
void test_the_first_solicit_interval_is_past_the_initial_timeout_on_any_draw(void)
{
    // A draw that gives the term nothing: the interval is IRT and one millisecond.
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_SOL_TIMEOUT_MS + 1u,
                                     due_at_from(work_a, 0u, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u),
                                     "a zero draw did not take the smallest step past IRT");

    // A draw that gives it the whole term: the interval is IRT and that term.
    arm(work_b, WORK_B_BYTES);
    bind_ok(work_b, &g_cfg_a);
    IDEMIP_DHCP6_IO(work_b)->start_args.xid = 0x00ABCDEFu;
    IDEMIP_DHCP6_IO(work_b)->start_args.now_ms = 0u;
    IDEMIP_DHCP6_IO(work_b)->start_args.rand = 0u;
    Dhcp6.start(work_b);
    tick(work_b, 0u, 0xFFFFFFFFu);
    const embed_u32 drawn = due_at_from(work_b, 0u, 4u * IDEMIP_DHCP6_SOL_TIMEOUT_MS, 0u);
    TEST_ASSERT_TRUE_MESSAGE(drawn > IDEMIP_DHCP6_SOL_TIMEOUT_MS + 1u, "the draw took nothing at all");
    TEST_ASSERT_TRUE_MESSAGE(drawn <= IDEMIP_DHCP6_SOL_TIMEOUT_MS + rand_bound(IDEMIP_DHCP6_SOL_TIMEOUT_MS),
                             "the interval left sec 15's tenth");
}

// sec 18.2.1 gives the Solicit no MRC and no MRD, which sec 15 says means "the message exchange is
// not terminated" by either - so the count of transmissions is one a silent network can leave
// running. It holds at the top of its own width rather than turning over and reading as an exchange
// that has just begun.
void test_the_transmission_count_holds_at_the_top_of_its_width(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    embed_u32 now = 0u;
    for (unsigned k = 0; k < 300u; k++)
    {
        now = due_at_from(work_a, now, now + (2u * IDEMIP_DHCP6_SOL_MAX_RT_MS), 0u);
        tick(work_a, now, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
        build(work_a);
    }
    // Still soliciting, and still owed one message rather than a first message all over again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_SOLICIT, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    const embed_u32 due = due_at_from(work_a, now, now + (2u * IDEMIP_DHCP6_SOL_MAX_RT_MS), 0u);
    TEST_ASSERT_TRUE_MESSAGE(due - now > (IDEMIP_DHCP6_SOL_MAX_RT_MS >> 1),
                             "the interval fell back to the start of the backoff");
}

// sec 7.7: "The value 0xffffffff is taken to mean \"infinity\" when used as a lifetime". sec 18.2.5
// ends the Rebind "when the valid lifetimes of all leases across all IAs have expired", and a
// lifetime that never expires never ends it: the exchange runs on rather than reading the wrap of a
// deadline as a deadline met.
void test_an_infinite_lifetime_never_spends_the_deadline_of_an_exchange(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY);

    tick(work_a, 10000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 20000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);

    // Far past every finite lifetime the Reply could have carried, and the Rebind is still running.
    tick(work_a, 0x7FFFFFFFu, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an infinite valid lifetime ended the Rebind");
}

// sec 18.2.10.1 sends the Request "if any of the IAs in the Reply message contain the NoBinding
// status code", and it is written for the two exchanges that can be answered that way. A Request
// answered NoBinding is not one of them - it is already the message that recovery would send - and a
// Renew answered NoBinding by a server whose identifier cannot be recorded has nowhere to send it.
void test_a_no_binding_reply_that_is_not_a_renew_or_a_rebind_sends_no_request(void)
{
    // In REQUESTING, where the Request that recovery would send is the message already outstanding.
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    tick(work_a, 20000u, 0u);
    tick(work_a, 20000u, 0u);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 1, (embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);

    const embed_u32 xid_held = IDEMIP_DHCP6_IO(work_a)->xid;
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, xid_held);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 1, (embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "a Request answered NoBinding started another exchange");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(xid_held, IDEMIP_DHCP6_IO(work_a)->xid,
                                     "the Request answered NoBinding was sent again under a new id");

    // In RENEWING, answered by a server whose DUID is one octet past what sec 21.2 allows.
    static embed_u8 huge[IDEMIP_DHCP6_DUID_MAX + 1u];
    fill_bytes(huge, 0xCD, EMBED_SIZEOF(huge));
    to_bound(work_b, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_b, 10000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_b)->state);
    tick(work_b, 10000u, 0u);
    build(work_b);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_b)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(huge, (embed_u16)EMBED_SIZEOF(huge));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 1, (embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_b)->state,
                                  "a Request went to a server whose identifier could not be recorded");
}

// A server can give NoBinding for the whole message and send no IA. The Renew then goes on to a Request.
void test_a_no_binding_for_the_whole_reply_sends_a_request(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    tick(work_a, 10000u, 0u);
    (void)build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_status((embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 7.7 takes 0xffffffff "to mean \"infinity\" when used as a lifetime ... or a value for T1 or T2",
// and sec 18.2.4's Renew/Reply exchange ends when T2 is reached. A T2 that is never reached never
// ends it: the Renew runs on rather than reading the wrap of a deadline as a deadline met.
void test_an_infinite_t2_never_terminates_the_renew(void)
{
    to_bound(work_a, &g_cfg_a, 10u, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY, IDEMIP_DHCP6_INFINITY);
    tick(work_a, 10000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 0x7FFFFFFFu, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an infinite T2 started the Rebind");
}

// An option is read for what it carries, so one carrying nothing usable is one the client passes
// over. RFC 9915 sec 21.4 Figure 15 fixes the IA_NA header at IAID, T1 and T2 before any
// IA_NA-options, so a shorter one is not an IA_NA; RFC 3646 sec 3's option "provides a list of one
// or more IPv6 addresses of DNS recursive name servers", so an empty list names no server; and RFC
// 9915 sec 21.23 gives the Information Refresh Time option an "option-len 4".
void test_an_option_that_carries_nothing_usable_is_passed_over(void)
{
    arm_start(work_a, &g_cfg_a, 0x00ABCDEFu);
    build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 0u, 0u);
    build(work_a);

    // An IA_NA that ends before its T2: sec 21.4's fixed fields are not all there.
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_IA_NA, (embed_u16)(IDEMIP_DHCP6_IA_NA_FIXED_LEN - 4u)), g_cfg_a.iaid);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "an IA_NA shorter than its own fixed fields assigned a lease");

    // The lease arrives and the exchange finishes.
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 10u, 20u, g_lease, 300u, 400u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);

    // The other two options are read by the sec 18.2.6 Information-request exchange, so a stateless
    // client is where a list of no servers and a refresh time of the wrong width are passed over.
    arm_start(work_b, &g_cfg_b, 0x00BEEF01u);
    build(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_b)->state);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00BEEF01u);
    msg_clientid(&g_cfg_b);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    (void)msg_opt(IDEMIP_DHCP6_OPT_DNS_SERVERS, 0u);
    (void)msg_opt(IDEMIP_DHCP6_OPT_INFO_REFRESH, (embed_u16)(IDEMIP_DHCP6_INFO_REFRESH_LEN - 1u));
    feed(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_b)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_DHCP6_IO(work_b)->dns_count,
                                    "a name server list of no servers was reported as servers");
    // sec 21.23 makes this option "an upper bound for how long a client should wait before refreshing
    // information", and without a usable one the wait is the default rather than a value read out of
    // the wrong octets.
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_DHCP6_IRT_DEFAULT_S, IDEMIP_DHCP6_IO(work_b)->t1_s,
                                     "a refresh time of the wrong width was read as one");
}

// --- sec 21.21 and sec 21.22, prefix delegation ------------------------------------

// The times that the client picks yield to the time that the server gave. RFC 7550 sec 4.3: with "T1_PD of 0 / T2_PD of
// 1800", "this value cannot be greater than the T2 value (1800)".
void test_a_time_the_client_picks_keeps_t1_before_t2(void)
{
    to_bound(work_a, &g_cfg_a, 0u, 100u, 3600u, 7200u);
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_DHCP6_IO(work_a)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_DHCP6_IO(work_a)->t2_s);
    to_bound(work_b, &g_cfg_a, 5000u, 0u, 3600u, 7200u);
    TEST_ASSERT_EQUAL_UINT32(5000u, IDEMIP_DHCP6_IO(work_b)->t1_s);
    TEST_ASSERT_EQUAL_UINT32(5000u, IDEMIP_DHCP6_IO(work_b)->t2_s);
}

// sec 18.2.10.1: "Discard any leases from the IA, as recorded by the client, that have a valid lifetime of 0". With the
// one lease gone the client looks for a server again.
void test_a_renewal_that_withdraws_the_address_restarts_discovery(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    tick(work_a, 10000u, 0u);
    tick(work_a, 10000u, 0u);
    (void)build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_a);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    msg_ia_na(g_cfg_a.iaid, 0u, 0u, g_lease, 0u, 0u, 0, 0u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_DHCP6_IO(work_a)->addr[0]);
}

// A bind drops the server and the lease that the borrow held, so the same server can offer a lease again.
void test_a_bind_drops_the_lease_of_the_one_before(void)
{
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
    bind_ok(work_a, &g_cfg_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_IDLE, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP6_IO(work_a)->valid_s);
    TEST_ASSERT_TRUE(idemip_bytes_zero(IDEMIP_DHCP6_IO(work_a)->addr, 16u));
    to_bound(work_a, &g_cfg_a, 10u, 20u, 300u, 400u);
}

static const IdemIpDhcp6Cfg g_cfg_pd = {.duid = g_duid_a,
                                        .iaid = 0x0A0A0A0Au,
                                        .pd_iaid = 0x0A0A0A0Au,
                                        .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a),
                                        .prefix_delegation = EMBED_TRUE};

// A build without prefix delegation refuses it. So does each build for a stateless client, for a client that wants
// neither kind of lease, and for a length past 128 bits.
void test_bind_takes_prefix_delegation_with_its_feature_alone(void)
{
    IdemIpDhcp6Cfg cfg[4] = {g_cfg_pd, g_cfg_pd, g_cfg_pd, g_cfg_a};
    cfg[1].stateless = EMBED_TRUE;
    cfg[2].pd_hint_len = 129u;
    cfg[3].prefix_only = EMBED_TRUE;
    for (embed_word i = 0u; i < 4u; i++)
    {
        const IdemIpStatus want = (IDEMIP_ENABLE_DHCP6_PD && i == 0u) ? IDEMIP_OK : IDEMIP_ERR;
        IDEMIP_DHCP6_IO(work_a)->bind_args.cfg = &cfg[i];
        Dhcp6.bind(work_a);
        TEST_ASSERT_EQUAL_INT(want, IDEMIP_DHCP6_IO(work_a)->status);
    }
}

#if IDEMIP_ENABLE_DHCP6_PD
#define PD_IAID 0x0A0A0A0Au // the same number as the IAID of the IA_NA, which sec 21.21 allows
#define PD_XID 0x00ABCDEFu

static const embed_u8 g_pfx[3][IDEMIP_IP6_ADDR_LEN] = {
    {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01}, {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02}, {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x03}};

static embed_u8 *g_ia; // the option-code of the IA_PD in progress

static void pd_grow(void)
{
    put16(g_ia + 2, (embed_u16)((embed_word)(g_msg + g_msg_len - g_ia) - IDEMIP_DHCP6_OPT_HDR_LEN));
}

static void pd_begin(embed_u32 iaid, embed_u32 t1, embed_u32 t2)
{
    embed_u8 *const data = msg_opt(IDEMIP_DHCP6_OPT_IA_PD, IDEMIP_DHCP6_IA_NA_FIXED_LEN);
    g_ia = data - IDEMIP_DHCP6_OPT_HDR_LEN;
    put32(data, iaid);
    put32(data + 4, t1);
    put32(data + 8, t2);
}

static embed_u8 *pd_prefix(const embed_u8 *prefix, embed_u8 len, embed_u32 preferred, embed_u32 valid)
{
    embed_u8 *const data = msg_opt(IDEMIP_DHCP6_OPT_IAPREFIX, IDEMIP_DHCP6_IAPREFIX_FIXED_LEN);
    put32(data, preferred);
    put32(data + 4, valid);
    data[IDEMIP_DHCP6_IAPREFIX_OFF_LEN] = len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = data + IDEMIP_DHCP6_IAPREFIX_OFF_PREFIX, .at = prefix, .size = 16u);
    pd_grow();
    return data;
}

static void pd_status(embed_u16 code)
{
    msg_status(code);
    pd_grow();
}

static void reply_begin(embed_u8 *w, embed_u8 type)
{
    msg_begin(type, IDEMIP_DHCP6_IO(w)->xid);
    msg_clientid(&g_cfg_pd);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
}

// The option data of the IA_PD of the built message, or EMBED_NULL.
static const embed_u8 *out_pd(embed_u16 *len)
{
    return out_opt(IDEMIP_DHCP6_OPT_IA_PD, len);
}

// A Solicit sent, then an Advertise of preference 255 with the address and one prefix, then the Request sent.
static void pd_to_requesting(embed_u8 *w, const IdemIpDhcp6Cfg *cfg)
{
    arm_start(w, cfg, PD_XID);
    (void)build(w);
    reply_begin(w, (embed_u8)IDEMIP_DHCP6_ADVERTISE);
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    msg_ia_na(cfg->iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[0], 48u, 100u, 200u);
    feed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(w)->state);
    tick(w, 0u, 0u);
    (void)build(w);
}

// BOUND from 0 ms: the address with T1 100 and T2 200, valid 4000, and g_pfx[0]/48 with T1 50 and T2 150, valid @p
// valid.
static void pd_to_bound(embed_u8 *w, embed_u32 valid)
{
    pd_to_requesting(w, &g_cfg_pd);
    reply_begin(w, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 100u, 200u, g_lease, 300u, 4000u, 0, 0u);
    pd_begin(PD_IAID, 50u, 150u);
    (void)pd_prefix(g_pfx[0], 48u, 60u, valid);
    feed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(w)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(w)->state);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_DHCP6_IO(w)->prefix_count);
}

// The Renew of T1, sent.
static void pd_to_renewing(embed_u8 *w, embed_u32 valid)
{
    pd_to_bound(w, valid);
    tick(w, 50000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(w)->state);
    tick(w, 50000u, 0u);
    (void)build(w);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_RENEW, IDEMIP_DHCP6_IO(w)->msg_type);
}

static void expect_state(const embed_u8 *w, IdemIpStatus status, IdemIpDhcp6State state, embed_u8 prefixes)
{
    const Dhcp6Io *const io = (const Dhcp6Io *)(const void *)w;
    TEST_ASSERT_EQUAL_INT(status, io->status);
    TEST_ASSERT_EQUAL_INT(state, io->state);
    TEST_ASSERT_EQUAL_UINT8(prefixes, io->prefix_count);
}

// The next message of the client, after one step at @p now.
static embed_u8 next_message(embed_u32 now)
{
    tick(work_a, now, 0u);
    TEST_ASSERT_NOT_EQUAL_UINT(0u, build(work_a));
    return IDEMIP_DHCP6_IO(work_a)->msg_type;
}

static IdemIpStatus begun(void (*entry)(embed_u8 *))
{
    entry(work_a);
    return IDEMIP_DHCP6_IO(work_a)->status;
}

// RFC 9915 sec 18.2.12: "If the client has any valid delegated prefixes obtained from the server, it sends Renew (as if
// the T1 time expired) as described in Section 18.2.4." With an address alone it "sends Confirm as described in Section
// 18.2.3", and with "only network information" it "sends an Information-request as described in Section 18.2.6".
//
// RFC 7844 sec 4.4: "Clients MUST only include server identifier values that were received with the current link-layer
// address,"
void test_a_change_of_the_prefixes_of_the_link_starts_an_exchange(void)
{
    Dhcp6.renew(EMBED_NULL);
    Dhcp6.refresh(EMBED_NULL);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, begun(Dhcp6.refresh), "no bind ran");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, begun(Dhcp6.renew), "no bind ran");
    bind_ok(work_a, &g_cfg_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, begun(Dhcp6.refresh), "the client is idle");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, begun(Dhcp6.renew), "the client is idle");

    pd_to_bound(work_a, 4000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, begun(Dhcp6.refresh));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_RENEW, next_message(1000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, begun(Dhcp6.refresh), "an exchange runs");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, begun(Dhcp6.renew), "an exchange runs");

    Dhcp6.stop(work_a);
    to_bound(work_a, &g_cfg_a, 500u, 800u, 900u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, begun(Dhcp6.refresh));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_CONFIRM, next_message(1000u));

    Dhcp6.stop(work_a);
    static const IdemIpDhcp6Cfg stateless = {
        .duid = g_duid_a, .duid_len = EMBED_SIZEOF(g_duid_a), .stateless = EMBED_TRUE};
    arm_start(work_a, &stateless, 0x00ABCDEFu);
    (void)build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00ABCDEFu);
    msg_clientid(&stateless);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, begun(Dhcp6.renew), "a stateless client has no lease");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, begun(Dhcp6.refresh));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_INFORMATION_REQUEST, next_message(1000u));
    Dhcp6.stop(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, begun(Dhcp6.refresh), "the client is idle");

#if IDEMIP_ENABLE_DHCP_ANONYMITY
    // RFC 7844 sec 4.2 has no Confirm for an anonymous client.
    static const IdemIpDhcp6Cfg hidden = {
        .duid = g_duid_a, .duid_len = EMBED_SIZEOF(g_duid_a), .anonymous = EMBED_TRUE};
    to_bound(work_a, &hidden, 500u, 800u, 900u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, begun(Dhcp6.refresh));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_RENEW, next_message(1000u));
#endif
}

// RFC 9915 sec 18.2.4: the client "MAY include an IA option for each binding it desires but has been unable to obtain."
// So a client that has an address and then wants a prefix asks for it with a Renew.
void test_a_client_that_wants_a_prefix_later_renews(void)
{
    static IdemIpDhcp6Cfg cfg;
    cfg = g_cfg_pd;
    cfg.prefix_delegation = EMBED_FALSE;
    to_bound(work_a, &cfg, 500u, 800u, 900u, 1000u);
    cfg.prefix_delegation = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, begun(Dhcp6.renew));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_RENEW, next_message(1000u));
    embed_u16 len = 0u;
    TEST_ASSERT_NOT_NULL(out_pd(&len));
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len));
}

// The earliest lease and the earliest T1 end the wait, whichever association has them.
//
// RFC 9915 sec 18.1: "a client MUST be prepared to select appropriate T1/T2 times as described in Section 18.2.4."
// RFC 9915 sec 18.2.4: "as the client SHOULD renew/ rebind all IAs from the server at the same time, the client MUST
// select T1 and T2 times from all IA options"
// RFC 9915 sec 21.21: "the client MUST use the values in the T1 and T2 fields for the T1 and T2 timers, unless values
// in those fields are 0."
void test_the_wait_of_a_client_with_a_prefix(void)
{
    pd_to_bound(work_a, 200u);
    TEST_ASSERT_EQUAL_UINT32(50000u, wait_in(work_a, 0u));
    embed_u32 now = 0u;
    while (IDEMIP_DHCP6_IO(work_a)->prefix_count != 0u)
    {
        now = wait_out(work_a, now);
        (void)build(work_a);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(200000u, now, "the prefix ended, and the address is there");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 18.2.1: the client uses "IA_PD options (see Section 21.21) to request prefix delegation", T1 and T2 are 0, and
// the IA_PD is empty with no preference. sec 21.22 has the unspecified prefix with a length give one.
//
// RFC 9915 sec 18.1: "a client SHOULD use a single transaction for all of the IA options required on an interface"
// RFC 9915 sec 18.2.4: "The client SHOULD NOT include an IA Prefix option with the "IPv6-prefix" field set to 0 unless
// it is supplying a hint for the prefix length."
// RFC 9915 sec 21.21: "In a message sent by a client to a server, the T1 and T2 fields SHOULD be set to 0."
// RFC 9915 sec 21.22: "In a message sent by a client to a server, the preferred-lifetime and valid-lifetime fields
// SHOULD be set to 0."
// RFC 9915 sec 21.22: "The client SHOULD NOT send an IA Prefix option with 0 in the "prefix- length" field"
// RFC 7084 sec 4.2: "The router MUST act as a requesting router for the purposes of DHCPv6 prefix delegation
// ([RFC3633])."
void test_the_solicit_asks_for_a_prefix(void)
{
    embed_u16 len = 0u;
    arm_start(work_a, &g_cfg_pd, PD_XID);
    (void)build(work_a);
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len));
    const embed_u8 *ia = out_pd(&len);
    TEST_ASSERT_NOT_NULL(ia);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN, len);
    TEST_ASSERT_EQUAL_HEX32(PD_IAID, rd32(ia));
    TEST_ASSERT_EQUAL_UINT32(0u, rd32(ia + 4));
    TEST_ASSERT_EQUAL_UINT32(0u, rd32(ia + 8));

    IdemIpDhcp6Cfg cfg = g_cfg_pd;
    cfg.pd_hint_len = 56u;
    cfg.prefix_only = EMBED_TRUE;
    arm_start(work_b, &cfg, PD_XID);
    (void)build(work_b);
    TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len), "a client of prefixes alone asked for an address");
    ia = out_pd(&len);
    TEST_ASSERT_NOT_NULL(ia);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN + 4u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN, len);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_IAPREFIX, rd16(ia + 12));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IAPREFIX_FIXED_LEN, rd16(ia + 14));
    TEST_ASSERT_EQUAL_UINT8(56u, ia[16u + IDEMIP_DHCP6_IAPREFIX_OFF_LEN]);
    TEST_ASSERT_TRUE(idemip_bytes_zero(ia + 16u + IDEMIP_DHCP6_IAPREFIX_OFF_PREFIX, IDEMIP_IP6_ADDR_LEN));
}

// The Request carries the prefix that the Advertise offered, with lifetimes of 0. The Reply assigns it. sec 18.2.4
// gives the client the "earliest T1/T2" of its associations.
//
// RFC 9915 sec 14.2: "it SHOULD pick renew and/or rebind transmission times so all IA options are handled in one
// exchange, if possible."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST support DHCPv6 prefix delegation requesting router behavior"
void test_a_reply_delegates_a_prefix_beside_the_address(void)
{
    embed_u16 len = 0u;
    pd_to_requesting(work_a, &g_cfg_pd);
    const embed_u8 *const ia = out_pd(&len);
    TEST_ASSERT_NOT_NULL(ia);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN + 4u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN, len);
    TEST_ASSERT_TRUE(idemip_bytes_zero(ia + 16, 8u));
    TEST_ASSERT_EQUAL_UINT8(48u, ia[16u + IDEMIP_DHCP6_IAPREFIX_OFF_LEN]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[0], ia + 16u + IDEMIP_DHCP6_IAPREFIX_OFF_PREFIX, 16u);

    pd_to_bound(work_b, 1000u);
    const Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_b);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, io->addr, 16u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[0], io->prefixes[0].prefix, 16u);
    TEST_ASSERT_EQUAL_UINT8(48u, io->prefixes[0].len);
    TEST_ASSERT_EQUAL_UINT32(60u, io->prefixes[0].preferred_s);
    TEST_ASSERT_EQUAL_UINT32(1000u, io->prefixes[0].valid_s);
    TEST_ASSERT_EQUAL_UINT32(50u, io->t1_s);
    TEST_ASSERT_EQUAL_UINT32(150u, io->t2_s);
}

// sec 18.2.9 ignores an Advertise with "no addresses" and "no delegated prefixes". One with either is usable, and of
// two with the same preference the client takes the one that offers more.
void test_the_advertise_that_offers_more_wins_at_the_same_preference(void)
{
    arm_start(work_a, &g_cfg_pd, PD_XID);
    (void)build(work_a);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_ADVERTISE);
    msg_ia_na(g_cfg_pd.iaid, 0u, 0u, EMBED_NULL, 0u, 0u, 1, (embed_u16)IDEMIP_DHCP6_STATUS_NO_ADDRS_AVAIL);
    pd_begin(PD_IAID, 0u, 0u);
    pd_status((embed_u16)IDEMIP_DHCP6_STATUS_NO_PREFIX_AVAIL);
    feed(work_a);
    expect_state(work_a, IDEMIP_ERR, IDEMIP_DHCP6_SOLICITING, 0u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_STATUS_NO_PREFIX_AVAIL, IDEMIP_DHCP6_IO(work_a)->status_code);

    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_ADVERTISE);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[1], 56u, 100u, 200u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_SOLICITING, 1u);

    for (embed_word i = 0u; i < 2u; i++)
    {
        reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_ADVERTISE);
        msg_ia_na(g_cfg_pd.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
        if (i == 0u)
        {
            pd_begin(PD_IAID, 0u, 0u);
            (void)pd_prefix(g_pfx[0], 48u, 100u, 200u);
        }
        feed(work_a);
        expect_state(work_a, (i == 0u) ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP6_SOLICITING, 1u);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[0], IDEMIP_DHCP6_IO(work_a)->prefixes[0].prefix, 16u);
    }
}

// sec 18.2: "the client SHOULD use the best configuration available and continue to request the additional IAs in
// subsequent messages." The prefix that the server did not have comes with a later Renew.
//
// RFC 9915 sec 14.2: "If the client received multiple IA options, it SHOULD pick renew and/or rebind transmission times
// so all IA options are handled in one exchange, if possible."
void test_a_renew_asks_again_for_the_prefix_the_server_did_not_have(void)
{
    embed_u16 len = 0u;
    pd_to_requesting(work_a, &g_cfg_pd);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 10u, 20u, g_lease, 300u, 400u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    pd_status((embed_u16)IDEMIP_DHCP6_STATUS_NO_PREFIX_AVAIL);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 0u);
    TEST_ASSERT_EQUAL_UINT32(10u, IDEMIP_DHCP6_IO(work_a)->t1_s);

    tick(work_a, 10000u, 0u);
    tick(work_a, 10000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_NOT_NULL(out_pd(&len));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN, len);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 10u, 20u, g_lease, 300u, 400u, 0, 0u);
    pd_begin(PD_IAID, 5u, 20u);
    (void)pd_prefix(g_pfx[0], 48u, 300u, 400u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_EQUAL_UINT32(5u, IDEMIP_DHCP6_IO(work_a)->t1_s);
}

// sec 18.2.10.1, of a Reply without one of the associations: the client can "wait for the normal retransmission time
// (as if the Reply message had not been received)", and it "continues to use other bindings for which the server did
// return information."
void test_a_renew_goes_on_for_the_association_the_reply_left_out(void)
{
    pd_to_renewing(work_a, 1000u);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 700u, 800u, 0, 0u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_RENEWING, 1u);
    TEST_ASSERT_EQUAL_UINT32(800u, IDEMIP_DHCP6_IO(work_a)->valid_s);
    tick(work_a, 50001u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DHCP6_IO(work_a)->status, "the Renew went out again at once");

    tick(work_a, 60000u, 0u);
    (void)build(work_a);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 700u, 800u, 0, 0u);
    pd_begin(PD_IAID, 400u, 600u);
    (void)pd_prefix(g_pfx[0], 48u, 700u, 800u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_EQUAL_UINT32(400u, IDEMIP_DHCP6_IO(work_a)->t1_s);
}

// A valid lifetime of 0 withdraws one prefix, and the address stays. A new prefix in the same Reply takes its place.
//
// RFC 9915 sec 18.2.4: "The client MUST NOT include addresses and prefixes in any IA option that the client did not
// obtain from the server or that are no longer valid (that have a valid lifetime of 0)."
void test_a_prefix_with_a_valid_lifetime_of_zero_is_withdrawn(void)
{
    pd_to_renewing(work_a, 1000u);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 700u, 800u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[2], 48u, 0u, 0u);
    (void)pd_prefix(g_pfx[0], 48u, 0u, 0u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 0u);

    pd_to_renewing(work_b, 1000u);
    reply_begin(work_b, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 700u, 800u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[0], 48u, 0u, 0u);
    (void)pd_prefix(g_pfx[1], 48u, 700u, 800u);
    feed(work_b);
    expect_state(work_b, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[1], IDEMIP_DHCP6_IO(work_b)->prefixes[0].prefix, 16u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IDEMIP_DHCP6_IO(work_b)->ended_count, "RFC 9096 sec 3.5 has it for the hosts");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[0], IDEMIP_DHCP6_IO(work_b)->prefixes[1].prefix, 16u);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_DHCP6_IO(work_b)->prefixes[1].valid_s);
}

// With no other place, a prefix takes the one of a prefix that the same Reply ends. The address of the Reply ends too.
void test_a_new_prefix_goes_before_the_news_of_an_old_one(void)
{
    pd_to_renewing(work_a, 1000u);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 0u, 0u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[0], 48u, 0u, 0u);
    (void)pd_prefix(g_pfx[2], 48u, 0u, 0u);
    (void)pd_prefix(g_pfx[1], 48u, 700u, 800u);
    feed(work_a);
    const Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, io->prefix_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[1], io->prefixes[0].prefix, 16u);
    TEST_ASSERT_EQUAL_UINT8(1u, io->ended_count);
    TEST_ASSERT_EQUAL_UINT32(0u, io->valid_s);
}

// Each lease ends with its own valid lifetime. The prefix goes and the address stays, and the client asks on.
void test_a_prefix_expires_by_itself(void)
{
    pd_to_renewing(work_a, 100u);
    tick(work_a, 100000u, 0u);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_RENEWING, 0u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lease, IDEMIP_DHCP6_IO(work_a)->addr, 16u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(200u, IDEMIP_DHCP6_IO(work_a)->t2_s,
                                     "an association with no lease kept its times");
    tick(work_a, 200000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REBINDING, IDEMIP_DHCP6_IO(work_a)->state);
}

// sec 18.2.10.1: on NoBinding the client "Sends a Request message to the server that responded" and "places IA options
// in this message for all IAs." The server then has no prefix, so the one it did not renew goes.
void test_a_prefix_with_no_binding_is_requested_again(void)
{
    embed_u16 len = 0u;
    pd_to_renewing(work_a, 1000u);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 700u, 800u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    pd_status((embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_REQUESTING, 1u);
    tick(work_a, 50000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_REQUEST, IDEMIP_DHCP6_IO(work_a)->msg_type);
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len));
    TEST_ASSERT_NOT_NULL(out_pd(&len));

    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 700u, 800u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    pd_status((embed_u16)IDEMIP_DHCP6_STATUS_NO_PREFIX_AVAIL);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 0u);
}

// sec 18.2.12: with "any valid delegated prefixes" the client sends a Rebind where a client of addresses sends a
// Confirm, at the pace of the Confirm. With no answer for CNF_MAX_RD it keeps its leases.
void test_a_client_with_a_prefix_checks_a_new_link_with_a_rebind(void)
{
    embed_u16 len = 0u;
    pd_to_bound(work_a, 1000u);
    Dhcp6.confirm(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_REBINDING, 1u);
    tick(work_a, 1000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_REBIND, IDEMIP_DHCP6_IO(work_a)->msg_type);
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len));
    TEST_ASSERT_NOT_NULL(out_pd(&len));
    tick(work_a, 2000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status, "the Rebind kept the pace of T2");
    tick(work_a, 1000u + IDEMIP_DHCP6_CNF_MAX_RD_MS, 0u);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
}

// sec 18.2.8: "The Decline message is not used in prefix delegation". The address goes, the prefix stays, and with no
// answer the same is true after the last try. A client of prefixes alone has no address to decline.
//
// RFC 9915 sec 18.2.8: "The client SHOULD NOT send a Release message for other bindings it may have received just
// because it sent a Decline message."
// RFC 9915 sec 18.2.8: "The client SHOULD retain the non-conflicting bindings."
// RFC 9915 sec 18.2.8: "The client SHOULD treat the failure to acquire a binding (due to the conflict) as equivalent to
// not having received the binding"
void test_a_decline_leaves_the_prefix(void)
{
    embed_u16 len = 0u;
    pd_to_bound(work_a, 1000u);
    Dhcp6.decline(work_a);
    tick(work_a, 1000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len));
    TEST_ASSERT_NULL(out_pd(&len));
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_TRUE(idemip_bytes_zero(IDEMIP_DHCP6_IO(work_a)->addr, 16u));
    Dhcp6.decline(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);

    pd_to_bound(work_b, 1000u);
    Dhcp6.decline(work_b);
    for (embed_u32 now = 1000u; now < 40000u; now += 100u)
    {
        tick(work_b, now, 0u);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_b)->state);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_DHCP6_IO(work_b)->prefix_count);
}

// sec 18.2.7: "The leases to be released MUST be included in the IAs." The Release names both, and with no address it
// has no IA_NA.
//
// RFC 9915 sec 18.2.7: "Any leases for the IAs the client wishes to continue to use MUST NOT be added to the IAs."
void test_a_release_gives_up_the_prefix_with_the_address(void)
{
    embed_u16 len = 0u;
    pd_to_bound(work_a, 1000u);
    Dhcp6.release(work_a);
    tick(work_a, 1000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len));
    TEST_ASSERT_NOT_NULL(out_pd(&len));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN + 4u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN, len);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_IDLE, 0u);

    IdemIpDhcp6Cfg cfg = g_cfg_pd;
    cfg.prefix_only = EMBED_TRUE;
    cfg.rapid_commit = EMBED_TRUE;
    arm_start(work_b, &cfg, PD_XID);
    (void)build(work_b);
    reply_begin(work_b, (embed_u8)IDEMIP_DHCP6_REPLY);
    (void)msg_opt(IDEMIP_DHCP6_OPT_RAPID_COMMIT, 0u);
    msg_ia_na(cfg.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[0], 48u, 100u, 200u);
    feed(work_b);
    expect_state(work_b, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_zero(IDEMIP_DHCP6_IO(work_b)->addr, 16u),
                             "an address nobody asked for was taken");
    Dhcp6.release(work_b);
    tick(work_b, 1000u, 0u);
    (void)build(work_b);
    TEST_ASSERT_NULL(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len));
    TEST_ASSERT_NOT_NULL(out_pd(&len));
}

// Each unusable IA Prefix option is passed over: a length of 0 or past 128, a preferred lifetime past the valid one
// (sec 21.22), the prefix ::, a failure in its own options, and one cut short. Another IA_PD comes first, and the
// client finds its own behind it.
//
// RFC 9915 sec 21.22: "The client MUST discard any prefixes for which the preferred lifetime is greater than the valid
// lifetime."
void test_an_unusable_prefix_is_passed_over(void)
{
    static const embed_u8 none[IDEMIP_IP6_ADDR_LEN] = {0u};
    pd_to_requesting(work_a, &g_cfg_pd);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    pd_begin(PD_IAID + 1u, 0u, 0u);
    (void)pd_prefix(g_pfx[2], 48u, 100u, 200u);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[0], 0u, 100u, 200u);
    (void)pd_prefix(g_pfx[0], 129u, 100u, 200u);
    (void)pd_prefix(g_pfx[0], 48u, 201u, 200u);
    (void)pd_prefix(none, 48u, 100u, 200u);
    (void)msg_opt(IDEMIP_DHCP6_OPT_IAPREFIX, IDEMIP_DHCP6_IAPREFIX_FIXED_LEN - 1u);
    embed_u8 *const refused = pd_prefix(g_pfx[0], 48u, 100u, 200u);
    put16(refused - 2, IDEMIP_DHCP6_IAPREFIX_FIXED_LEN + 6u);
    pd_status((embed_u16)IDEMIP_DHCP6_STATUS_UNSPEC_FAIL);
    (void)pd_prefix(g_pfx[1], 56u, 100u, 200u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[1], IDEMIP_DHCP6_IO(work_a)->prefixes[0].prefix, 16u);
    TEST_ASSERT_EQUAL_UINT8(56u, IDEMIP_DHCP6_IO(work_a)->prefixes[0].len);
    TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_zero(IDEMIP_DHCP6_IO(work_a)->addr, 16u),
                             "an address that only the Advertise offered was used");
}

// The client holds IDEMIP_DHCP6_PD_MAX prefixes. The first ones of a message stay, and a full table gives up one that
// the message does not have for one that it does. The same prefix twice takes one place, and its length tells two
// apart.
void test_the_prefixes_stop_at_their_bound(void)
{
    TEST_ASSERT_EQUAL_UINT(2u, IDEMIP_DHCP6_PD_MAX);
    pd_to_requesting(work_a, &g_cfg_pd);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    pd_begin(PD_IAID, 10u, 20u);
    (void)pd_prefix(g_pfx[0], 48u, 100u, 200u);
    (void)pd_prefix(g_pfx[0], 48u, 100u, 300u);
    (void)pd_prefix(g_pfx[0], 56u, 100u, 200u);
    (void)pd_prefix(g_pfx[1], 48u, 100u, 200u);
    feed(work_a);
    const Dhcp6Io *const io = IDEMIP_DHCP6_IO(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 2u);
    TEST_ASSERT_EQUAL_UINT32(300u, io->prefixes[0].valid_s);
    TEST_ASSERT_EQUAL_UINT8(56u, io->prefixes[1].len);

    tick(work_a, 10000u, 0u);
    tick(work_a, 10000u, 0u);
    (void)build(work_a);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    pd_begin(PD_IAID, 10u, 20u);
    (void)pd_prefix(g_pfx[2], 48u, 100u, 200u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 2u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[2], io->prefixes[0].prefix, 16u);
    TEST_ASSERT_EQUAL_UINT8(56u, io->prefixes[1].len);
}
#endif

#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
// --- RFC 6603, the Prefix Exclude option --------------------------------------------

// An IA Prefix option of @p len bits with a Prefix Exclude option of @p octets octets of data in it.
static void ex_prefix(const embed_u8 *prefix, embed_u8 len, embed_u32 valid, const embed_u8 *option, embed_u16 octets)
{
    embed_u8 *const data = pd_prefix(prefix, len, 0u, valid);
    embed_u8 *const to = msg_opt(IDEMIP_DHCP6_OPT_PD_EXCLUDE, octets);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = to, .at = option, .size = octets);
    put16(data - 2, (embed_u16)(IDEMIP_DHCP6_IAPREFIX_FIXED_LEN + IDEMIP_DHCP6_OPT_HDR_LEN + octets));
    pd_grow();
}

static void ex_reply(embed_u8 *w, const embed_u8 *prefix, embed_u8 len, const embed_u8 *option, embed_u16 octets)
{
    pd_to_requesting(w, &g_cfg_pd);
    reply_begin(w, (embed_u8)IDEMIP_DHCP6_REPLY);
    pd_begin(PD_IAID, 0u, 0u);
    ex_prefix(prefix, len, 200u, option, octets);
}

// RFC 6603 sec 4.1: the client names the option "in a Solicit, Request, Renew, or Rebind message". One that wants no
// prefix does not.
//
// RFC 6603 sec 5.1: "the requesting router SHOULD include the OPTION_PD_EXCLUDE option code in the OPTION_ORO option in
// Solicit messages." RFC 6603 sec 6.1: "The requesting router SHOULD include the OPTION_PD_EXCLUDE option code in the
// OPTION_ORO option for DHCPv6 messages"
void test_a_client_of_prefixes_asks_for_the_exclude_option(void)
{
    embed_u16 len = 0u;
    arm_start(work_a, &g_cfg_pd, PD_XID);
    (void)build(work_a);
    const embed_u8 *oro = out_opt(IDEMIP_DHCP6_OPT_ORO, &len);
    TEST_ASSERT_NOT_NULL(oro);
    TEST_ASSERT_EQUAL_UINT16(10u, len);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_PD_EXCLUDE, rd16(oro + 8));
    arm_start(work_b, &g_cfg_a, PD_XID);
    (void)build(work_b);
    oro = out_opt(IDEMIP_DHCP6_OPT_ORO, &len);
    TEST_ASSERT_NOT_NULL(oro);
    TEST_ASSERT_EQUAL_UINT16(8u, len);
}

// The example of RFC 6603 sec 4.2: 2001:db8:dead:beef::/64 out of 2001:db8:dead:bee0::/59 is one octet, 0x78. sec 6.1
// has the Release carry it back, and a Renew does not have it.
//
// RFC 7084 sec 4.2: "The IPv6 CE router SHOULD support the [RFC6603] Prefix Exclude option."
// RFC 6603 sec 4.2: "The extracted subnet ID MUST be left-shifted to start from a full octet boundary"
// RFC 6603 sec 4.2: "The subnet ID MUST be zero-padded to the next full octet boundary."
// RFC 6603 sec 4.2: "The OPTION_PD_EXCLUDE option MUST only be included in the OPTION_IAPREFIX IAprefix-options
// [RFC3633] field." RFC 6603 sec 4.2: "Any prefix excluded from the delegated prefix MUST be contained in
// OPTION_PD_EXCLUDE options within the corresponding OPTION_IAPREFIX." RFC 6603 sec 6.1: "The prefix(es) to be released
// MUST be included in the IA_PDs along with the excluded prefix included in the OPTION_PD_EXCLUDE option." RFC 6603
// sec 6.1: "The requesting router MUST NOT use the OPTION_PD_EXCLUDE option to introduce an additional excluded prefix
// in the Release message for which it originally got a valid binding."
void test_the_excluded_prefix_is_that_of_the_rfc_example(void)
{
    static const embed_u8 delegated[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xe0};
    static const embed_u8 excluded[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0d, 0xb8, 0xde, 0xad, 0xbe, 0xef};
    static const embed_u8 option[] = {64u, 0x78u};
    embed_u16 len = 0u;
    ex_reply(work_a, delegated, 59u, option, (embed_u16)EMBED_SIZEOF(option));
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_EQUAL_UINT8(64u, IDEMIP_DHCP6_IO(work_a)->prefixes[0].excluded_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(excluded, IDEMIP_DHCP6_IO(work_a)->prefixes[0].excluded, 16u);

    Dhcp6.confirm(work_a);
    tick(work_a, 1000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_NOT_NULL(out_pd(&len));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN + 4u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN, len);

    Dhcp6.release(work_a);
    tick(work_a, 1000u, 0u);
    (void)build(work_a);
    const embed_u8 *const ia = out_pd(&len);
    TEST_ASSERT_NOT_NULL(ia);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN + 4u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN + 6u, len);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IAPREFIX_FIXED_LEN + 6u, rd16(ia + 14));
    const embed_u8 *const back = ia + 16u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN;
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_PD_EXCLUDE, rd16(back));
    TEST_ASSERT_EQUAL_UINT16(2u, rd16(back + 2));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, back + 4, EMBED_SIZEOF(option));
}

// RFC 6603 sec 5.1: "The requesting router MUST proceed to the Prefix Delegation procedure described in Section 6.1."
// RFC 6603 sec 5.1: "If the Advertise message did not include the OPTION_PD_EXCLUDE option, then the requesting router
// MUST fall back to normal behavior"
void test_an_advertise_with_or_without_an_exclusion_gets_a_request(void)
{
    static const embed_u8 option[] = {56u, 1u};
    for (unsigned with = 0u; with < 2u; with++)
    {
        embed_u16 len = 0u;
        arm_start(work_a, &g_cfg_pd, PD_XID);
        (void)build(work_a);
        reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_ADVERTISE);
        msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
        msg_ia_na(g_cfg_pd.iaid, 0u, 0u, g_lease, 100u, 200u, 0, 0u);
        pd_begin(PD_IAID, 0u, 0u);
        if (with != 0u)
        {
            ex_prefix(g_pfx[0], 48u, 200u, option, (embed_u16)EMBED_SIZEOF(option));
        }
        else
        {
            (void)pd_prefix(g_pfx[0], 48u, 100u, 200u);
        }
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
        tick(work_a, 0u, 0u);
        (void)build(work_a);
        const embed_u8 *const ia = out_pd(&len);
        TEST_ASSERT_NOT_NULL(ia);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_IA_NA_FIXED_LEN + 4u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN, len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[0], ia + 16u + IDEMIP_DHCP6_IAPREFIX_OFF_PREFIX, 16u);
        Dhcp6.clear(work_a);
    }
}

// The longest subnet ID is 16 octets: 127 bits, from bit 1 to the end of the address. It comes back as it was sent.
void test_the_longest_excluded_prefix_goes_there_and_back(void)
{
    static const embed_u8 delegated[IDEMIP_IP6_ADDR_LEN] = {0x80};
    static const embed_u8 excluded[IDEMIP_IP6_ADDR_LEN] = {0xA0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                                           0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x81};
    static const embed_u8 option[] = {128u, 0x40, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0E,
                                      0x10, 0x12, 0x14, 0x16, 0x18, 0x1A, 0x1D, 0x02};
    embed_u16 len = 0u;
    ex_reply(work_a, delegated, 1u, option, (embed_u16)EMBED_SIZEOF(option));
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(excluded, IDEMIP_DHCP6_IO(work_a)->prefixes[0].excluded, 16u);
    Dhcp6.release(work_a);
    tick(work_a, 1000u, 0u);
    (void)build(work_a);
    const embed_u8 *const ia = out_pd(&len);
    TEST_ASSERT_NOT_NULL(ia);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, ia + 16u + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN + 4u, EMBED_SIZEOF(option));
}

// RFC 6603 sec 4.2 has the prefix-len "between 'OPTION_IAPREFIX prefix-length'+1 and 128", and an option-len that goes
// with it. With an option that breaks a rule the client does not know what to leave out, so it does not take the
// prefix.
//
// RFC 6603 sec 4.2: "The prefix-len MUST be between 'OPTION_IAPREFIX prefix-length'+1 and 128."
// RFC 6603 sec 4.2: "The prefix in the OPTION_PD_EXCLUDE option MUST be part of the delegated prefix in the
// OPTION_IAPREFIX."
void test_a_prefix_whose_exclusion_is_unusable_is_passed_over(void)
{
    static const embed_u8 option[5][4] = {{56u}, {48u, 0u}, {129u, 0u}, {56u, 1u, 0u}, {64u, 1u}};
    static const embed_u16 octets[5] = {1u, 2u, 2u, 3u, 2u};
    for (embed_word i = 0u; i < 5u; i++)
    {
        ex_reply(work_a, g_pfx[0], 48u, option[i], octets[i]);
        feed(work_a);
        expect_state(work_a, IDEMIP_ERR, IDEMIP_DHCP6_REQUESTING, 1u);
    }
    // sec 4.1: "There can be at most one OPTION_PD_EXCLUDE option in one OPTION_IAPREFIX option."
    static const embed_u8 good[] = {56u, 1u};
    ex_reply(work_a, g_pfx[0], 48u, good, 2u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg_opt(IDEMIP_DHCP6_OPT_PD_EXCLUDE, 2u), .at = good, .size = 2u);
    put16(g_ia + 4u + IDEMIP_DHCP6_IA_NA_FIXED_LEN + 2u, IDEMIP_DHCP6_IAPREFIX_FIXED_LEN + 12u);
    pd_grow();
    feed(work_a);
    expect_state(work_a, IDEMIP_ERR, IDEMIP_DHCP6_REQUESTING, 1u);
}

// A valid lifetime of 0 withdraws a prefix with an unusable option too.
void test_a_withdrawal_does_not_need_a_usable_exclusion(void)
{
    static const embed_u8 bad[] = {48u, 0u};
    pd_to_renewing(work_a, 1000u);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    msg_ia_na(g_cfg_pd.iaid, 500u, 600u, g_lease, 700u, 800u, 0, 0u);
    pd_begin(PD_IAID, 0u, 0u);
    ex_prefix(g_pfx[0], 48u, 0u, bad, 2u);
    feed(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 0u);
}
#endif

// --- RFC 7844, the anonymity profile ------------------------------------------

static const IdemIpDhcp6Cfg g_cfg_anon = {.duid = g_duid_a,
                                          .iaid = 0x00020000u,
                                          .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a),
                                          .rapid_commit = EMBED_TRUE,
                                          .anonymous = EMBED_TRUE};

static IdemIpStatus anon_bind(const IdemIpDhcp6Cfg *cfg)
{
    IDEMIP_DHCP6_IO(work_a)->bind_args.cfg = cfg;
    Dhcp6.bind(work_a);
    return IDEMIP_DHCP6_IO(work_a)->status;
}

// Sec 4.3 takes a DUID-LL and a DUID-LLT and no other type, and sec 4.5.2 has an IAID of zero for the one prefix. A
// build without the feature refuses the profile.
//
// RFC 7844 sec 4.3: "DHCPv6 clients MUST use DUID format number 3 -- link-layer address."
// RFC 7844 sec 4.3: "The DUID type SHOULD be set to 1 (DUID-LLT)."
// RFC 7844 sec 4.5.2: "SHOULD set the IAID value to zero,"
void test_the_profile_takes_the_duid_types_of_sec_4_3_alone(void)
{
    const IdemIpStatus kept = IDEMIP_ENABLE_DHCP_ANONYMITY ? IDEMIP_OK : IDEMIP_ERR;
    embed_u8 duid[EMBED_SIZEOF(g_duid_a)];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = duid, .at = g_duid_a, .size = EMBED_SIZEOF(duid));
    IdemIpDhcp6Cfg cfg = g_cfg_anon;
    cfg.duid = duid;
    for (embed_u8 type = 0u; type < 6u; type++)
    {
        duid[1] = type;
        const embed_bool taken = (embed_bool)(type == IDEMIP_DHCP6_DUID_TYPE_LLT || type == IDEMIP_DHCP6_DUID_TYPE_LL);
        TEST_ASSERT_EQUAL_INT(taken ? kept : IDEMIP_ERR, anon_bind(&cfg));
    }
    cfg = g_cfg_anon;
    cfg.pd_iaid = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, anon_bind(&cfg));
}

#if IDEMIP_ENABLE_DHCP_ANONYMITY
// Sec 4.1 and sec 4.6: the options and the requested codes come in every order. The Solicit has no other option, and
// its list has SOL_MAX_RT and the name servers alone.
//
// RFC 7844 sec 4.1: "SHOULD limit the subset of options sent in messages to the subset listed in the following
// sections."
// RFC 7844 sec 4.1: "SHOULD randomize the ordering of options before sending any DHCPv6 message."
// RFC 7844 sec 4.5: "SHOULD request addresses using the IA for the Non-temporary Addresses option (IA_NA, code 3)
// [RFC3315]."
// RFC 7844 sec 4.6: "The client intending to protect its privacy SHOULD only request a minimal subset of options and
// SHOULD randomly shuffle the ordering of option codes in the ORO."
// RFC 7844 sec 4.6.1: "clients SHOULD NOT include such instances of options,"
void test_the_anonymous_solicit_comes_in_every_order(void)
{
    embed_u8 first[256] = {0u};
    embed_u8 asked[256] = {0u};
    for (embed_u32 i = 0u; i < 400u; i++)
    {
        embed_u16 len = 0u;
        Dhcp6.clear(work_a);
        bind_ok(work_a, &g_cfg_anon);
        IDEMIP_DHCP6_IO(work_a)->start_args.xid = 0x00112233u;
        IDEMIP_DHCP6_IO(work_a)->start_args.now_ms = 0u;
        IDEMIP_DHCP6_IO(work_a)->start_args.rand = i * 0x9E3779B9u;
        Dhcp6.start(work_a);
        tick(work_a, 2000u, 0u);
        TEST_ASSERT_TRUE(build(work_a) != 0u);
        first[rd16(g_out + IDEMIP_DHCP6_MSG_OFF_OPTIONS)] = 1u;
        embed_word count = 0u;
        embed_word at = IDEMIP_DHCP6_MSG_OFF_OPTIONS;
        while (at < g_out_len)
        {
            at += opt_span(g_out + at);
            count++;
        }
        TEST_ASSERT_EQUAL_UINT(5u, count);
        const embed_u8 *const oro = out_opt(IDEMIP_DHCP6_OPT_ORO, &len);
        TEST_ASSERT_NOT_NULL(oro);
        TEST_ASSERT_EQUAL_UINT16(4u, len);
        asked[rd16(oro)] = 1u;
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_DHCP6_OPT_SOL_MAX_RT + IDEMIP_DHCP6_OPT_DNS_SERVERS, rd16(oro) + rd16(oro + 2));
    }
    static const embed_u8 codes[5] = {IDEMIP_DHCP6_OPT_CLIENTID, IDEMIP_DHCP6_OPT_ELAPSED_TIME, IDEMIP_DHCP6_OPT_IA_NA,
                                      IDEMIP_DHCP6_OPT_ORO, IDEMIP_DHCP6_OPT_RAPID_COMMIT};
    for (embed_word i = 0u; i < 5u; i++)
    {
        TEST_ASSERT_EQUAL_UINT8(1u, first[codes[i]]);
    }
    TEST_ASSERT_EQUAL_UINT8(1u, asked[IDEMIP_DHCP6_OPT_SOL_MAX_RT]);
    TEST_ASSERT_EQUAL_UINT8(1u, asked[IDEMIP_DHCP6_OPT_DNS_SERVERS]);
}

// Sec 4.3.1: the Information-request has no Client Identifier. RFC 9915 sec 16.10 then has the Reply without one, so a
// client discards a Reply with its DUID.
//
// RFC 9915 sec 16.10: "If the client did not include a Client Identifier option in the original message, the Reply
// message MUST NOT include a Client Identifier option."
// RFC 8504 sec 6.5: "DHCPv6 client anonymity profiles SHOULD be supported as described in [RFC7844] to minimize the
// disclosure of identifying information."
// RFC 7844 sec 4.3.1: "SHOULD NOT include client identifiers in their Information-request messages."
void test_the_anonymous_information_request_names_no_client(void)
{
    static IdemIpDhcp6Cfg cfg;
    embed_u16 len = 0u;
    cfg = g_cfg_anon;
    cfg.stateless = EMBED_TRUE;
    arm_start(work_a, &cfg, 0x00112233u);
    TEST_ASSERT_TRUE(build(work_a) != 0u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_INFORMATION_REQUEST, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    TEST_ASSERT_NULL(out_opt(IDEMIP_DHCP6_OPT_CLIENTID, &len));

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&cfg);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);

    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
}

// Sec 4.2: a Confirm shows the addresses of the last link, so the profile sends none, and the lease stays.
//
// RFC 7844 sec 4.4: "Clients MUST only include server identifier values that were received with the current link-layer
// address,"
void test_the_profile_sends_no_confirm(void)
{
    to_bound(work_a, &g_cfg_anon, 100u, 200u, 300u, 400u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    Dhcp6.confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
}
#endif

// --- the hold of RFC 9762 ---------------------------------------------------------

#if IDEMIP_ENABLE_DHCP6_PD
static const IdemIpDhcp6Cfg g_cfg_only = {.duid = g_duid_a,
                                          .pd_iaid = PD_IAID,
                                          .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a),
                                          .pd_hint_len = 64u,
                                          .prefix_delegation = EMBED_TRUE,
                                          .prefix_only = EMBED_TRUE};

// A client for prefixes alone, with its Request sent.
static void only_to_requesting(embed_u8 *w)
{
    arm_start(w, &g_cfg_only, PD_XID);
    (void)build(w);
    reply_begin(w, (embed_u8)IDEMIP_DHCP6_ADVERTISE);
    msg_pref(IDEMIP_DHCP6_PREF_IMMEDIATE);
    pd_begin(PD_IAID, 0u, 0u);
    (void)pd_prefix(g_pfx[0], 64u, 100u, 200u);
    feed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_REQUESTING, IDEMIP_DHCP6_IO(w)->state);
    tick(w, 0u, 0u);
    (void)build(w);
}

// The Reply to its Request or its Rebind: g_pfx[0]/64 with T1 50, T2 150 and a valid lifetime of 400.
static void only_reply(embed_u8 *w)
{
    reply_begin(w, (embed_u8)IDEMIP_DHCP6_REPLY);
    pd_begin(PD_IAID, 50u, 150u);
    (void)pd_prefix(g_pfx[0], 64u, 200u, 400u);
    feed(w);
    expect_state(w, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
}
#endif

// RFC 9762 sec 7.1: with an empty list "the client SHOULD stop requesting or renewing prefixes via DHCPv6 prefix
// delegation", and "The lifetimes of any prefixes already obtained via DHCPv6 are unaffected." So T1 and T2 pass with
// no message, and the prefix goes at the end of its own valid lifetime.
void test_rfc9762_a_hold_sends_nothing_and_keeps_the_prefix(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    only_to_requesting(work_a);
    only_reply(work_a);
    Dhcp6.hold(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    Dhcp6.renew(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status, "the client is on hold");
    for (embed_u32 now_ms = 50000u; now_ms < 400000u; now_ms += 50000u)
    {
        tick(work_a, now_ms, 0u);
        expect_state(work_a, IDEMIP_BUSY, IDEMIP_DHCP6_BOUND, 1u);
        TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    }
    tick(work_a, 400000u, 0u);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_IDLE, 0u);
    tick(work_a, 500000u, 0u);
    expect_state(work_a, IDEMIP_BUSY, IDEMIP_DHCP6_IDLE, 0u);

    // A new start asks for a prefix again, and its renewals run.
    only_to_requesting(work_a);
    only_reply(work_a);
    tick(work_a, 50000u, 0u); // the bind starts the clock of the client again
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
#else
    Dhcp6.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
#endif
}

// A hold ends the exchange that runs. A client with no prefix goes to IDLE, and one in a Renew keeps its prefix. A
// Release is the end of the leases, so a hold waits for it.
void test_rfc9762_a_hold_ends_the_exchange_that_runs(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    arm_start(work_a, &g_cfg_only, PD_XID);
    Dhcp6.hold(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_IDLE, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, build(work_a));
    Dhcp6.hold(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_IDLE, 0u);

    only_to_requesting(work_a);
    Dhcp6.hold(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_IDLE, 0u);

    only_to_requesting(work_a);
    only_reply(work_a);
    tick(work_a, 50000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 50000u, 0u);
    Dhcp6.hold(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, build(work_a), "the Renew was still owed");

    Dhcp6.release(work_a);
    Dhcp6.hold(work_a);
    expect_state(work_a, IDEMIP_BUSY, IDEMIP_DHCP6_RELEASING, 1u);
#endif
}

// RFC 9762 sec 7.1: when the list gets a prefix again, a client with a delegated prefix "MUST perform a REBIND". That
// ends the hold, and the renewals run again.
void test_rfc9762_a_rebind_ends_the_hold(void)
{
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
    only_to_requesting(work_a);
    only_reply(work_a);
    Dhcp6.hold(work_a);
    Dhcp6.confirm(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_REBINDING, 1u);
    tick(work_a, 11000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_REBIND, IDEMIP_DHCP6_IO(work_a)->msg_type);

    // The list can empty again while the Rebind runs. The prefix stays, and the next Rebind gets a Reply.
    Dhcp6.hold(work_a);
    expect_state(work_a, IDEMIP_OK, IDEMIP_DHCP6_BOUND, 1u);
    Dhcp6.confirm(work_a);
    tick(work_a, 11000u, 0u);
    (void)build(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DHCP6_REBIND, IDEMIP_DHCP6_IO(work_a)->msg_type);
    only_reply(work_a);
    tick(work_a, 61000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
#endif
}

// A client that also has an address has another reason to renew, so a hold refuses it, and one with no configuration.
void test_rfc9762_a_hold_is_for_a_client_of_prefixes_alone(void)
{
    Dhcp6.hold(EMBED_NULL);
    Dhcp6.clear(work_a);
    Dhcp6.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    bind_ok(work_a, &g_cfg_a);
    Dhcp6.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}

// --- the duration of an exchange --------------------------------------------------

// RFC 9915 sec 18.2.12 has a client check its leases when "The client returns from sleep mode", and the clock then
// jumps past CNF_MAX_RD. RFC 9915 sec 15: "the message exchange fails once MRD seconds have elapsed since the client
// first transmitted the message", so a Confirm that has not gone out has not failed. The ten seconds run from the first
// one.
void test_a_confirm_after_a_sleep_goes_out(void)
{
    to_bound(work_a, &g_cfg_a, 10000u, 20000u, 30000u, 40000u);
    Dhcp6.confirm(work_a);
    tick(work_a, 3600000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_CONFIRMING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "the exchange failed unsent");
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_CONFIRM, g_out[IDEMIP_DHCP6_MSG_OFF_TYPE]);
    tick(work_a, 3600000u + IDEMIP_DHCP6_CNF_MAX_RD_MS - 1u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_CONFIRMING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 3600000u + IDEMIP_DHCP6_CNF_MAX_RD_MS, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
}

// The first Confirm waits a random time of up to one second (RFC 9915 sec 18.2.3), and a sleep in that time is the
// same.
void test_a_confirm_that_waits_through_a_sleep_goes_out(void)
{
    to_bound(work_a, &g_cfg_a, 10000u, 20000u, 30000u, 40000u);
    Dhcp6.confirm(work_a);
    tick(work_a, 1000u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DHCP6_IO(work_a)->status);
    tick(work_a, 3600000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_CONFIRMING, IDEMIP_DHCP6_IO(work_a)->state,
                                  "the exchange failed unsent");
    TEST_ASSERT_TRUE(build(work_a) > 0u);
}

#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
// --- the Reconfigure message -------------------------------------------------------

static const IdemIpDhcp6Cfg g_cfg_re = {
    .duid = g_duid_a, .iaid = 0x0A0A0A0Au, .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a), .reconfigure = EMBED_TRUE};
static const IdemIpDhcp6Cfg g_cfg_re_info = {.duid = g_duid_a,
                                             .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a),
                                             .stateless = EMBED_TRUE,
                                             .reconfigure = EMBED_TRUE};
static const embed_u8 g_key[IDEMIP_DHCP6_AUTH_VALUE_LEN] = {1u, 2u,  3u,  4u,  5u,  6u,  7u,  8u,
                                                            9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u};

// RFC 9915 sec 21.11, Figure 21, with the authentication information of sec 20.4.1.
static embed_u8 *msg_auth(embed_u8 type, embed_u32 replay, const embed_u8 *value)
{
    embed_u8 *const auth = msg_opt(IDEMIP_DHCP6_OPT_AUTH, IDEMIP_DHCP6_AUTH_LEN);
    auth[0] = 3u;
    auth[1] = 1u;
    auth[2] = 0u;
    put32(auth + 3, 0u);
    put32(auth + 7, replay);
    auth[11] = type;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = auth + 12, .src = value, .bytes = IDEMIP_DHCP6_AUTH_VALUE_LEN);
    return auth;
}

// The HMAC-MD5 of the message, with its own field at zero, into that field.
static void sign(embed_u8 *auth)
{
    static embed_u64 work[(IDEMIP_MD5_WORK_BYTES + 7u) / 8u];
    embed_u8 *const hash = (embed_u8 *)(void *)work;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = auth + 12, .val = 0, .bytes = IDEMIP_DHCP6_AUTH_VALUE_LEN);
    md5.hmac_begin(hash, g_key, EMBED_SIZEOF(g_key));
    md5.take(hash, g_msg, g_msg_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = auth + 12, .src = md5.hmac_finish(hash),
               .bytes = IDEMIP_DHCP6_AUTH_VALUE_LEN);
}

static IdemIpStatus reconfigure(embed_u8 *w, embed_u8 asked, embed_u32 replay)
{
    msg_begin((embed_u8)IDEMIP_DHCP6_RECONFIGURE, 0u);
    msg_clientid(&g_cfg_re);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    *msg_opt(IDEMIP_DHCP6_OPT_RECONF_MSG, 1u) = asked;
    sign(msg_auth(2u, replay, g_key));
    feed(w);
    return IDEMIP_DHCP6_IO(w)->status;
}

// A Reply to the Renew that the client has out, with the lease again.
static void renewed_for(embed_u8 *w, const embed_u8 *server, embed_bool accept, embed_u32 replay, embed_u32 t1)
{
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(w)->xid);
    msg_clientid(&g_cfg_re);
    msg_serverid(server, 8u);
    msg_ia_na(g_cfg_re.iaid, t1, 2u * t1, g_lease, 3u * t1, 4u * t1, 0, 0u);
    if (accept)
    {
        (void)msg_opt(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, 0u);
    }
    (void)msg_auth(1u, replay, g_key);
    feed(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(w)->state);
}

static void renewed(embed_u8 *w, const embed_u8 *server, embed_bool accept, embed_u32 replay)
{
    renewed_for(w, server, accept, replay, 100u);
}

// A client at 10 seconds with a lease of 400, and with a Renew that is out.
static void to_renew(embed_u8 *w, const IdemIpDhcp6Cfg *cfg)
{
    to_bound(w, cfg, 10u, 200u, 300u, 400u);
    tick(w, 10000u, 0u);
    tick(w, 10000u, 0u);
    TEST_ASSERT_TRUE(build(w) > 0u);
}

// The same one with the key of its server, which has the replay detection value 1.
static void with_key(embed_u8 *w)
{
    to_renew(w, &g_cfg_re);
    embed_u16 len = 1u;
    TEST_ASSERT_NOT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, &len), "the client says that it is willing");
    TEST_ASSERT_EQUAL_UINT16(0u, len);
    renewed(w, g_sduid, EMBED_TRUE, 1u);
}

// The digest is the one of another program. The server gets the message that it asks for.
//
// RFC 9915 sec 18.2: "The client SHOULD treat the Reconfigure message as if the T1 timer had expired."
// RFC 9915 sec 18.2.11: "the client MUST ignore any additional Reconfigure messages until the exchange is complete."
// RFC 9915 sec 15: "a client MUST listen for a Reconfigure if it has negotiated for its use with the server."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST be able to support the following DHCPv6 options: Identity Association for
// Non-temporary Address (IA_NA), Reconfigure Accept [RFC3315], and DNS_SERVERS [RFC3646]."
void test_a_reconfigure_starts_the_exchange_that_the_server_asks_for(void)
{
    static const embed_u8 want[IDEMIP_DHCP6_AUTH_VALUE_LEN] = {0xE3u, 0x2Fu, 0x27u, 0x2Du, 0xAFu, 0x8Au, 0x01u, 0xADu,
                                                               0x70u, 0xACu, 0xDDu, 0x51u, 0x51u, 0x25u, 0x48u, 0x02u};
    static const embed_u8 asked[2] = {(embed_u8)IDEMIP_DHCP6_RENEW, (embed_u8)IDEMIP_DHCP6_REBIND};
    static const IdemIpDhcp6State state[2] = {IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_REBINDING};
    with_key(work_a);
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, asked[i], 2u + i));
        if (i == 0u)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(want, g_msg + g_msg_len - EMBED_SIZEOF(want), EMBED_SIZEOF(want));
        }
        TEST_ASSERT_EQUAL_INT(state[i], IDEMIP_DHCP6_IO(work_a)->state);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, reconfigure(work_a, asked[i], 9u), "the exchange runs");
        tick(work_a, 11000u + i, 0u);
        tick(work_a, 11000u + i, 0u);
        TEST_ASSERT_TRUE(build(work_a) > 0u);
        TEST_ASSERT_EQUAL_HEX8(asked[i], g_out[0]);
        renewed(work_a, g_sduid, EMBED_FALSE, 1u);
    }
}

// A server can change the limit. The rule about two values that differ is for the Advertise messages of one Solicit,
// and a Reply gives the one that the client then runs with.
//
// RFC 9915 sec 21.25: "the client MUST set its internal INF_MAX_RT parameter to the value contained in the INF_MAX_RT
// option."
void test_a_later_reply_gives_a_new_limit(void)
{
    static const embed_u32 limits_s[3] = {IDEMIP_DHCP6_MAX_RT_MIN_S, 300u, 120u};
    arm_start(work_b, &g_cfg_b, 0x00112233u);
    for (unsigned c = 0u; c < 3u; c++)
    {
        msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_b)->xid);
        msg_clientid(&g_cfg_b);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        put32(msg_opt(IDEMIP_DHCP6_OPT_INF_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), limits_s[c]);
        msg_status((embed_u16)IDEMIP_DHCP6_STATUS_UNSPEC_FAIL);
        feed(work_b);
    }
    embed_u32 now = 0u;
    embed_u32 rt = 0u;
    for (embed_u32 step = 0u; step < 14u; step++)
    {
        rt = due_at_from(work_b, now, now + (4u * IDEMIP_DHCP6_INF_MAX_RT_MS), 0u) - now;
        now += rt;
        tick(work_b, now, 0u);
    }
    TEST_ASSERT_UINT32_WITHIN(rand_bound(120000u), 120000u, rt);
}

// A client with a lease sends an Information-request where a server asks for one. The limit of its interval is
// INF_MAX_RT, which an Advertise of the lease or a Reply of this exchange can give, and SOL_MAX_RT is no limit of it.
//
// RFC 9915 sec 21.25: "the client MUST set its internal INF_MAX_RT parameter to the value contained in the INF_MAX_RT
// option."
// RFC 9915 sec 18.2.9: "MUST process an included INF_MAX_RT option"
void test_a_client_with_a_lease_has_the_limit_of_its_information_request(void)
{
    static const embed_u16 codes[2] = {IDEMIP_DHCP6_OPT_INF_MAX_RT, IDEMIP_DHCP6_OPT_SOL_MAX_RT};
    for (unsigned c = 0u; c < 3u; c++)
    {
        // The lease lasts for days, so no Renew takes the place of the exchange.
        arm_start(work_a, &g_cfg_re, 0x00ABCDEFu);
        if (c == 2u)
        {
            // An Advertise with no address, which the client passes over, and the limit in it stays.
            msg_begin((embed_u8)IDEMIP_DHCP6_ADVERTISE, 0x00ABCDEFu);
            msg_clientid(&g_cfg_re);
            msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
            put32(msg_opt(IDEMIP_DHCP6_OPT_INF_MAX_RT, IDEMIP_DHCP6_MAX_RT_LEN), IDEMIP_DHCP6_MAX_RT_MIN_S);
            feed(work_a);
            TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_a)->state);
        }
        solicit_to_bound(work_a, &g_cfg_re, 10u, 200u, 300u, 400u);
        tick(work_a, 10000u, 0u);
        tick(work_a, 10000u, 0u);
        TEST_ASSERT_TRUE(build(work_a) > 0u);
        renewed_for(work_a, g_sduid, EMBED_TRUE, 1u, 200000u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 2u));
        embed_u32 now = 11000u;
        tick(work_a, now, 0u);
        tick(work_a, now, 0u);
        TEST_ASSERT_TRUE(build(work_a) > 0u);
        // The Reply fails, so the client goes on, and it takes the limit out of it.
        msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
        msg_clientid(&g_cfg_re);
        msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        if (c < 2u)
        {
            put32(msg_opt(codes[c], IDEMIP_DHCP6_MAX_RT_LEN), IDEMIP_DHCP6_MAX_RT_MIN_S);
        }
        msg_status((embed_u16)IDEMIP_DHCP6_STATUS_UNSPEC_FAIL);
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
        embed_u32 rt = 0u;
        for (embed_u32 step = 0u; step < 14u; step++)
        {
            rt = due_at_from(work_a, now, now + (4u * IDEMIP_DHCP6_INF_MAX_RT_MS), 0u) - now;
            now += rt;
            tick(work_a, now, 0u);
        }
        const embed_u32 limit = (c != 1u) ? IDEMIP_DHCP6_MAX_RT_MIN_S * 1000u : IDEMIP_DHCP6_INF_MAX_RT_MS;
        TEST_ASSERT_UINT32_WITHIN(rand_bound(limit), limit, rt);
    }
}

// The configuration alone comes again, and the lease keeps its times.
//
// RFC 9915 sec 18.2.6: "When responding to a Reconfigure, the client MUST include a Server Identifier option (see
// Section 21.3) with the identifier from the Reconfigure message to which the client is responding."
void test_a_reconfigure_can_ask_for_an_information_request(void)
{
    with_key(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 2u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
    tick(work_a, 11000u, 0u);
    tick(work_a, 11000u, 0u);
    TEST_ASSERT_TRUE(build(work_a) > 0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_DHCP6_INFORMATION_REQUEST, g_out[0]);
    embed_u16 len = 0u;
    const embed_u8 *const server = out_opt(IDEMIP_DHCP6_OPT_SERVERID, &len);
    TEST_ASSERT_NOT_NULL(server);
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(g_sduid), len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_sduid, server, EMBED_SIZEOF(g_sduid));
    TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_DHCP6_OPT_IA_NA, &len), "sec 16.12 has a server discard one with an IA");
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
    msg_clientid(&g_cfg_re);
    msg_serverid(g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
    put32(msg_opt(IDEMIP_DHCP6_OPT_INFO_REFRESH, IDEMIP_DHCP6_INFO_REFRESH_LEN), 7000u);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_DHCP6_IO(work_a)->configured);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(100u, IDEMIP_DHCP6_IO(work_a)->t1_s, "the T1 is the one of the lease");
    tick(work_a, 110000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
}

// The server does not answer the Information-request. The lease has its Renew at T1, and its end.
void test_an_information_request_does_not_stop_the_lease(void)
{
    with_key(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 2u));
    embed_u32 now = 10000u;
    unsigned steps = 0u;
    while (now < 110000u && steps < 100u)
    {
        steps++;
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_INFO_REQUESTING, IDEMIP_DHCP6_IO(work_a)->state);
        (void)build(work_a);
        now += wait_in(work_a, now);
        tick(work_a, now, 0u);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(110000u, now, "the wait ends at T1");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_RENEWING, IDEMIP_DHCP6_IO(work_a)->state);
    with_key(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_b, (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 2u));
    tick(work_b, 410000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DHCP6_SOLICITING, IDEMIP_DHCP6_IO(work_b)->state, "the lease has ended");
}

// Each message has one fault, and the last one has none.
//
// RFC 9915 sec 16.11: "Clients MUST discard any Reconfigure message that meets any of the following conditions:"
// RFC 9915 sec 18.2.11: "The message MUST be dropped if it doesn't pass the validation, as explained in Section 16.11"
// RFC 9915 sec 18.2: "The client SHOULD be suspicious of the Reconfigure message (they may be faked), and it MUST NOT
// abandon any resources it might have already obtained."
// RFC 9915 sec 20.3: "A client that receives a message with the RDM field set to 0x00 MUST compare its replay detection
// field with the previous value sent by that same server (based on the Server Identifier option; see Section 21.3) and
// only accept the message if the received value is greater and record this as the new value."
// RFC 9915 sec 22.3: "a DHCP client MUST discard any Reconfigure message that does not include authentication or that
// does not pass the validation process for the authentication protocol."
void test_a_reconfigure_with_a_fault_is_discarded(void)
{
    enum
    {
        MULTICAST,
        NO_CLIENT,
        OTHER_CLIENT,
        NO_SERVER,
        OTHER_SERVER,
        NO_ASKED,
        LONG_ASKED,
        NO_SUCH_TYPE,
        NO_AUTH,
        SHORT_AUTH,
        PROTOCOL,
        ALGORITHM,
        METHOD,
        A_KEY,
        OLD_VALUE,
        DIGEST,
        BEHIND_DIGEST,
        NONE
    };
    with_key(work_a);
    for (unsigned fault = MULTICAST; fault <= NONE; fault++)
    {
        msg_begin((embed_u8)IDEMIP_DHCP6_RECONFIGURE, 0u);
        if (fault != NO_CLIENT)
        {
            msg_clientid((fault == OTHER_CLIENT) ? &g_cfg_b : &g_cfg_re);
        }
        if (fault != NO_SERVER)
        {
            msg_serverid((fault == OTHER_SERVER) ? g_sduid2 : g_sduid, (embed_u16)EMBED_SIZEOF(g_sduid));
        }
        if (fault != NO_ASKED)
        {
            *msg_opt(IDEMIP_DHCP6_OPT_RECONF_MSG, (fault == LONG_ASKED) ? 2u : 1u) =
                (embed_u8)((fault == NO_SUCH_TYPE) ? IDEMIP_DHCP6_RELEASE : IDEMIP_DHCP6_RENEW);
        }
        if (fault == SHORT_AUTH)
        {
            embed_u8 *const cut = msg_opt(IDEMIP_DHCP6_OPT_AUTH, IDEMIP_DHCP6_AUTH_LEN - 1u);
            cut[0] = 3u;
            cut[1] = 1u;
            cut[11] = 2u;
        }
        else if (fault != NO_AUTH)
        {
            embed_u8 *const auth = msg_auth((fault == A_KEY) ? 1u : 2u, (fault == OLD_VALUE) ? 1u : 2u, g_key);
            auth[0] = (embed_u8)(auth[0] + ((fault == PROTOCOL) ? 1u : 0u));
            auth[1] = (embed_u8)(auth[1] + ((fault == ALGORITHM) ? 1u : 0u));
            auth[2] = (embed_u8)(auth[2] + ((fault == METHOD) ? 1u : 0u));
            put16(msg_opt(IDEMIP_DHCP6_OPT_ELAPSED_TIME, 2u), 0u);
            sign(auth);
            auth[27] ^= (fault == DIGEST) ? 1u : 0u;
            g_msg[g_msg_len - 1u] ^= (fault == BEHIND_DIGEST) ? 1u : 0u;
        }
        IDEMIP_DHCP6_IO(work_a)->input_args.multicast = (embed_bool)(fault == MULTICAST);
        feed(work_a);
        TEST_ASSERT_EQUAL_INT((fault == NONE) ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT((fault == NONE) ? IDEMIP_DHCP6_RENEWING : IDEMIP_DHCP6_BOUND,
                              IDEMIP_DHCP6_IO(work_a)->state);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(400u, IDEMIP_DHCP6_IO(work_a)->valid_s, "the lease stays");
    }
}

// RFC 9915 sec 21.20: "In the absence of this option, the default behavior is that the client is unwilling to accept
// Reconfigure messages."
// RFC 9915 sec 20.3: "If this is the first time a client processes an Authentication option sent by a server, the
// client MUST record the replay detection value and skip the replay detection check."
void test_a_client_takes_a_key_from_its_server_alone(void)
{
    to_renew(work_a, &g_cfg_re);
    renewed(work_a, g_sduid, EMBED_FALSE, 5u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, reconfigure(work_a, 5u, 6u), "the server did not say that it accepts");
    to_renew(work_a, &g_cfg_re);
    renewed(work_a, g_sduid2, EMBED_TRUE, 5u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, reconfigure(work_a, 5u, 6u), "another server gave the key");
    to_renew(work_a, &g_cfg_a);
    embed_u16 len = 0u;
    TEST_ASSERT_NULL(out_opt(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, &len));
    renewed(work_a, g_sduid, EMBED_TRUE, 5u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, reconfigure(work_a, 5u, 6u), "the client did not ask for it");
    // A first value of zero is one too. An older value brings no key, and the value before it stays.
    to_renew(work_a, &g_cfg_re);
    renewed(work_a, g_sduid, EMBED_TRUE, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, 5u, 7u));
    tick(work_a, 11000u, 0u);
    tick(work_a, 11000u, 0u);
    (void)build(work_a);
    renewed(work_a, g_sduid, EMBED_TRUE, 6u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, reconfigure(work_a, 5u, 7u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, 5u, 8u));
    // The next server of a Rebind has a key of its own.
    tick(work_a, 12000u, 0u);
    tick(work_a, 12000u, 0u);
    (void)build(work_a);
    renewed(work_a, g_sduid, EMBED_TRUE, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, 6u, 10u));
    tick(work_a, 13000u, 0u);
    tick(work_a, 13000u, 0u);
    (void)build(work_a);
    renewed(work_a, g_sduid2, EMBED_FALSE, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, reconfigure(work_a, 5u, 11u), "the first server is not the server now");
}

// A client with no lease has no Renew and no Rebind to send.
void test_a_stateless_client_answers_a_reconfigure(void)
{
    static const embed_u8 *const servers[2] = {g_sduid, g_sduid2};
    arm_start(work_a, &g_cfg_re_info, 0x00112233u);
    for (unsigned i = 0u; i < 2u; i++)
    {
        (void)build(work_a);
        embed_u16 len = 0u;
        TEST_ASSERT_EQUAL(i != 0u, out_opt(IDEMIP_DHCP6_OPT_SERVERID, &len) != EMBED_NULL);
        TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, &len));
        msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, IDEMIP_DHCP6_IO(work_a)->xid);
        msg_clientid(&g_cfg_re);
        msg_serverid(servers[i], 8u);
        (void)msg_opt(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, 0u);
        (void)msg_auth(1u, 1u, g_key);
        feed(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
        if (i == 0u)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_RENEW, 2u));
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_REBIND, 2u));
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 2u));
            tick(work_a, 1000u, 0u);
            tick(work_a, 1000u, 0u);
        }
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 3u),
                                  "the second server is the server now");
    // A Server Identifier that is too long is none that the client can keep.
    arm_start(work_a, &g_cfg_re_info, 0x00112233u);
    (void)build(work_a);
    msg_begin((embed_u8)IDEMIP_DHCP6_REPLY, 0x00112233u);
    msg_clientid(&g_cfg_re);
    mmgr_buf_zero(msg_opt(IDEMIP_DHCP6_OPT_SERVERID, IDEMIP_DHCP6_DUID_MAX + 1u), IDEMIP_DHCP6_DUID_MAX + 1u);
    (void)msg_opt(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, 0u);
    (void)msg_auth(1u, 1u, g_key);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST, 2u));
}

#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_PD_PREFERRED
// RFC 9762 sec 7.1 has a client on hold send no message.
void test_a_client_on_hold_answers_no_reconfigure(void)
{
    static const IdemIpDhcp6Cfg cfg = {.duid = g_duid_a,
                                       .iaid = 0x0A0A0A0Au,
                                       .pd_iaid = PD_IAID,
                                       .duid_len = (embed_u16)EMBED_SIZEOF(g_duid_a),
                                       .prefix_delegation = EMBED_TRUE,
                                       .prefix_only = EMBED_TRUE,
                                       .reconfigure = EMBED_TRUE};
    pd_to_requesting(work_a, &cfg);
    reply_begin(work_a, (embed_u8)IDEMIP_DHCP6_REPLY);
    pd_begin(PD_IAID, 50u, 150u);
    (void)pd_prefix(g_pfx[0], 48u, 60u, 400u);
    (void)msg_opt(IDEMIP_DHCP6_OPT_RECONF_ACCEPT, 0u);
    (void)msg_auth(1u, 1u, g_key);
    feed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
    Dhcp6.hold(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, reconfigure(work_a, (embed_u8)IDEMIP_DHCP6_RENEW, 2u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, IDEMIP_DHCP6_IO(work_a)->state);
}
#endif
#endif

// The anonymity profile tells a server nothing of what the client can do. A build with no Reconfigure takes none.
void test_a_configuration_that_cannot_have_a_reconfigure_is_refused(void)
{
    IdemIpDhcp6Cfg cfg = g_cfg_a;
    cfg.reconfigure = EMBED_TRUE;
    IDEMIP_DHCP6_IO(work_a)->bind_args.cfg = &cfg;
    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_DHCP6_RECONFIGURE ? IDEMIP_OK : IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
    cfg.anonymous = EMBED_TRUE;
    Dhcp6.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DHCP6_IO(work_a)->status);
}
