// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for irdp_host: the default router list and the solicitations of RFC 1256 sec 5.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/icmp/irdp_host.h"

#include "src/checksum.h"
#include "src/ip/ip4_route.h"
#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_IRDP_HOST_BORROW + 16u))
#define IO IDEMIP_IRDP_HOST_IO(work)
#define NEVER IDEMIP_IRDP_NOT_DEFAULT
#define PLACES IDEMIP_IRDP_HOST_ROUTERS

// RFC 5737 sec 3 has these addresses for documentation.
#define SELF 0xC0000209u
#define NET 0xC0000200u // router k is NET + k
#define STRANGER 0xCB007101u
#define MASK24 0xFFFFFF00u

typedef struct
{
    embed_u32 addr;
    embed_i32 preference;
} Entry;

static embed_u8 *work;
static embed_u8 g_msg[8u + (4u * 255u)];
static embed_word g_len;
static embed_u8 g_out[16];
static IrdpHostAddress g_addrs[2];
static IrdpHostCfg g_cfg;

static IdemIpStatus call(void (*entry)(embed_u8 *))
{
    entry(work);
    return IO->status;
}

static IdemIpStatus at_time(void (*entry)(embed_u8 *), embed_u32 now_ms, embed_u32 rand)
{
    IO->time_args = (IrdpHostTimeArgs){.now_ms = now_ms, .rand = rand};
    return call(entry);
}

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_irdp_host);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0u, .bytes = IDEMIP_IRDP_HOST_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IRDP_HOST_BORROW, .val = CANARY, .bytes = 16u);
    g_addrs[0] = (IrdpHostAddress){.addr = SELF, .netmask = MASK24};
    g_addrs[1] = (IrdpHostAddress){.addr = 0xC6336409u, .netmask = 0xFFFFFFFEu};
    g_cfg = (IrdpHostCfg){.addresses = g_addrs, .count = 1u};
    IO->bind_args.cfg = &g_cfg;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.bind));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.start, 0u, 0u));
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_IRDP_HOST_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_IRDP_HOST_BORROW");
    }
}

// --- the helpers ---------------------------------------------------------------

static void checksum(void)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 2u, .val = idemip_cksum(g_msg, g_len),
               .width = MMGR_ENDIAN_16);
}

// A Router Advertisement with each entry @p words long.
static void advert_of(const Entry *entries, embed_u8 count, embed_u8 words, embed_u16 lifetime)
{
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    g_msg[0] = 9u;
    g_msg[4] = count;
    g_msg[5] = words;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 6u, .val = lifetime, .width = MMGR_ENDIAN_16);
    for (embed_word i = 0u; i < count; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 8u + (i * words * 4u), .val = entries[i].addr,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 12u + (i * words * 4u),
                   .val = (embed_u32)entries[i].preference, .width = MMGR_ENDIAN_32);
    }
    g_len = (embed_word)((embed_word)8u + ((embed_word)count * words * 4u));
    checksum();
}

static IdemIpStatus receive(embed_u32 now)
{
    IO->receive_args = (IrdpHostReceiveArgs){.msg = g_msg, .len = g_len};
    return at_time(IrdpHost.receive, now, 0u);
}

static void learn(embed_u32 addr, embed_i32 preference, embed_u16 lifetime, embed_u32 now)
{
    advert_of(&(Entry){.addr = addr, .preference = preference}, 1u, 2u, lifetime);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, receive(now));
}

static IdemIpStatus configure(embed_u32 addr, embed_i32 preference)
{
    IO->router_args = (IrdpHostRouterArgs){.addr = addr, .preference = preference};
    return call(IrdpHost.configure);
}

static void expect_change(embed_u32 router, embed_bool gone, embed_u8 rank)
{
    TEST_ASSERT_TRUE(IO->changed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.change));
    TEST_ASSERT_EQUAL_HEX32(router, IO->router);
    TEST_ASSERT_EQUAL(gone, IO->gone);
    TEST_ASSERT_EQUAL_UINT8(rank, IO->rank);
}

static void expect_no_change(void)
{
    TEST_ASSERT_FALSE(IO->changed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, call(IrdpHost.change));
}

static embed_u32 until(embed_u32 now_ms)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.wait, now_ms, 0u));
    return IO->until_ms;
}

// --- the borrow ------------------------------------------------------------------

// RFC 1256 sec 5.1: "A host that implements the ICMP router discovery messages must allow for the following variables
// to be configured by system management;"
void test_an_entry_needs_a_borrow_with_a_bind(void)
{
    void (*const entries[])(embed_u8 *) = {IrdpHost.renumber,  IrdpHost.wait,   IrdpHost.start,   IrdpHost.stop,
                                           IrdpHost.configure, IrdpHost.forget, IrdpHost.receive, IrdpHost.tick,
                                           IrdpHost.build,     IrdpHost.change};
    IrdpHost.bind(EMBED_NULL);
    IO->bind_args.cfg = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(IrdpHost.bind));
    IO->bind_args.cfg = &(IrdpHostCfg){.addresses = EMBED_NULL, .count = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(IrdpHost.bind));
    for (embed_word i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](EMBED_NULL);
        IO->status = IDEMIP_OK;
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(entries[i]));
    }
}

// --- the solicitations ---------------------------------------------------------------

// sec 5.3: up to MAX_SOLICITATIONS, the first after "a random amount of time between 0 and MAX_SOLICITATION_DELAY", and
// the others "at intervals of SOLICITATION_INTERVAL seconds, without randomization."
//
// RFC 1256 sec 2: "the host may retransmit the solicitation a small number of times, but then must desist from sending
// any more solicitations."
void test_three_solicitations_go_out(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.start, 0xFFFFFF00u, 0xFFFFFFFFu));
    TEST_ASSERT_EQUAL_UINT32(744u, IO->next_ms);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpHost.tick, 743u, 0u));
    IO->build_args = (IrdpHostBuildArgs){.out = g_out, .cap = EMBED_SIZEOF(g_out)};
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, call(IrdpHost.build), "none is due");
    embed_u32 now = 744u;
    for (embed_u8 left = 3u; left != 0u; left--)
    {
        TEST_ASSERT_EQUAL_UINT8(left, IO->left);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.tick, now, 0u));
        TEST_ASSERT_TRUE(IO->owed);
        IO->build_args = (IrdpHostBuildArgs){.out = g_out, .cap = 7u};
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(IrdpHost.build));
        IO->build_args = (IrdpHostBuildArgs){.out = EMBED_NULL, .cap = 8u};
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(IrdpHost.build));
        IO->build_args = (IrdpHostBuildArgs){.out = g_out, .cap = 8u};
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.build));
        static const embed_u8 want[8] = {10u, 0u, 0xF5u, 0xFFu, 0u, 0u, 0u, 0u};
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, g_out, 8u);
        TEST_ASSERT_EQUAL_UINT(8u, IO->len);
        TEST_ASSERT_EQUAL_HEX32(0xE0000002u, IO->dst);
        TEST_ASSERT_FALSE(IO->owed);
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpHost.tick, now + 2999u, 0u));
        now += 3000u;
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpHost.tick, now, 0u));
    // Another event of sec 5.3 has three more, and a link with no multicast gets them by broadcast.
    g_cfg.broadcast = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.start, now, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.tick, now, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.build));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, IO->dst);
}

// sec 5.3: after a valid advertisement with a neighbor "whose preference level is other than hex 80000000", the host
// "must desist from sending any solicitations on that interface (even if none have been sent yet)".
//
// RFC 1256 sec 5.3: "the host must desist from sending any solicitations on that interface (even if none have been sent
// yet)"
void test_an_advertisement_ends_the_solicitations(void)
{
    learn(STRANGER, 0, 1800u, 0u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(3u, IO->left, "the address is not a neighbor");
    learn(NET + 1u, NEVER, 1800u, 0u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(3u, IO->left, "the address is not a default router");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.tick, 0u, 0u));
    learn(NET + 1u, 0, 1800u, 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, IO->left);
    TEST_ASSERT_FALSE_MESSAGE(IO->owed, "one that waits for its build goes too");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpHost.tick, 100000u, 0u));
}

// --- the advertisements ------------------------------------------------------------------

// sec 5.2, each test of a Router Advertisement.
//
// RFC 1256 sec 5.2: "A host must silently discard any received Router Advertisement messages that do not satisfy the
// following validity checks:"
void test_an_advertisement_that_is_not_valid_is_discarded(void)
{
    const Entry two[] = {{.addr = NET + 1u}, {.addr = NET + 2u}};
    advert_of(two, 2u, 2u, 1800u);
    g_msg[8] ^= 1u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, receive(0u), "the checksum");
    advert_of(two, 2u, 2u, 1800u);
    g_msg[1] = 1u;
    checksum();
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, receive(0u), "the Code");
    advert_of(two, 2u, 2u, 1800u);
    g_msg[0] = 10u;
    checksum();
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, receive(0u), "a solicitation");
    advert_of(two, 0u, 2u, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, receive(0u), "Num Addrs");
    advert_of(two, 2u, 1u, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, receive(0u), "Addr Entry Size");
    advert_of(two, 2u, 2u, 1800u);
    g_len = (embed_word)(g_len - 1u);
    checksum();
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, receive(0u), "the ICMP length");
    g_len = 7u;
    checksum();
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, receive(0u), "no room for the first eight octets");
    IO->receive_args.msg = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(IrdpHost.receive));
    expect_no_change();

    // "any additional words of per-address information" and the octets past the last entry "are ignored".
    advert_of(two, 2u, 3u, 1800u);
    g_len += 6u;
    checksum();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, receive(0u));
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    expect_change(NET + 2u, EMBED_FALSE, 1u);
    expect_no_change();
}

// sec 5.3: a host "silently discards any Router Advertisement message that arrives on an interface for which the host's
// configured PerformRouterDiscovery flag is FALSE", and it cannot process one before it has an address.
void test_an_advertisement_needs_the_discovery_and_an_address(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.stop));
    TEST_ASSERT_EQUAL_UINT8(0u, IO->left);
    advert_of(&(Entry){.addr = NET + 1u}, 1u, 2u, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, receive(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.start, 0u, 0u));
    g_cfg.count = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, receive(0u));
    TEST_ASSERT_EQUAL_UINT8(3u, IO->left);
    g_cfg.count = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, receive(0u));
    expect_change(NET + 1u, EMBED_FALSE, 0u);
}

// sec 5.3 has the host ignore "any non-neighboring addresses". No host sends to these others either.
void test_an_address_that_is_no_router_is_ignored(void)
{
    const Entry entries[] = {{.addr = STRANGER},
                             {.addr = 0u},
                             {.addr = SELF},
                             {.addr = NET},
                             {.addr = NET + 255u},
                             {.addr = 0xC6336409u},
                             {.addr = 0xC6336408u, .preference = 7}};
    g_cfg.count = 2u;
    advert_of(entries, 7u, 2u, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, receive(0u));
    // RFC 3021 sec 2.1: each address of a link with a mask of 31 bits is one of a host.
    expect_change(0xC6336408u, EMBED_FALSE, 0u);
    expect_no_change();
    // An address with a mask that has every neighbor does not make a group or a loopback one a router.
    g_addrs[1].netmask = 0u;
    const Entry others[] = {{.addr = 0xE0000005u}, {.addr = 0x7F000001u}};
    advert_of(others, 2u, 2u, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, receive(0u));
    expect_no_change();
}

// --- the list -------------------------------------------------------------------------------

// sec 5.3: "its preference level is updated and its timer is reset", and "Whenever the timer expires in any entry that
// was created as a result of a received advertisement, that entry is discarded."
void test_a_router_stays_for_its_lifetime(void)
{
    learn(NET + 1u, 5, 10u, 1000u);
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    learn(NET + 2u, 6, 65535u, 1000u);
    expect_change(NET + 1u, EMBED_FALSE, 1u);
    expect_change(NET + 2u, EMBED_FALSE, 0u);
    learn(NET + 1u, 7, 10u, 6000u);
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    expect_change(NET + 2u, EMBED_FALSE, 1u);
    learn(NET + 1u, 7, 10u, 6000u);
    expect_no_change();
    (void)at_time(IrdpHost.tick, 15999u, 0u);
    expect_no_change();
    (void)at_time(IrdpHost.tick, 16000u, 0u);
    expect_change(NET + 1u, EMBED_TRUE, 0u);
    expect_change(NET + 2u, EMBED_FALSE, 0u);
    expect_no_change();
    (void)at_time(IrdpHost.tick, 1000u + 65534999u, 0u);
    expect_no_change();
    (void)at_time(IrdpHost.tick, 1000u + 65535000u, 0u);
    expect_change(NET + 2u, EMBED_TRUE, 0u);
}

// sec 4.3: a router that stops sends a Lifetime of 0. sec 4.1: the level 80000000 is "not to be used by neighboring
// hosts as a default router address".
void test_a_router_can_leave_the_list(void)
{
    learn(NET + 1u, 0, 1800u, 0u);
    learn(NET + 2u, 0, 1800u, 0u);
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    expect_change(NET + 2u, EMBED_FALSE, 1u);
    learn(NET + 1u, 0, 0u, 1u);
    expect_change(NET + 1u, EMBED_TRUE, 0u);
    expect_change(NET + 2u, EMBED_FALSE, 0u);
    learn(NET + 2u, NEVER, 1800u, 2u);
    expect_change(NET + 2u, EMBED_TRUE, 0u);
    // One that the list does not have changes nothing, and nor does one that came and went before the caller looked.
    learn(NET + 3u, 0, 0u, 3u);
    expect_no_change();
    learn(NET + 3u, 0, 1800u, 3u);
    learn(NET + 3u, 0, 0u, 4u);
    expect_no_change();
}

// sec 5.3: "the host should discard those addresses with lower preference levels in favor of those with higher levels."
void test_a_full_list_keeps_the_better_routers(void)
{
    for (embed_u32 k = 0u; k < PLACES; k++)
    {
        learn(NET + 1u + k, (embed_i32)k, 1800u, 0u);
    }
    for (embed_u32 k = 0u; k < PLACES; k++)
    {
        expect_change(NET + 1u + k, EMBED_FALSE, (embed_u8)(PLACES - 1u - k));
    }
    learn(NET + 100u, 0, 1800u, 0u);
    expect_no_change();
    learn(NET + 100u, 1, 1800u, 0u);
    expect_change(NET + 1u, EMBED_TRUE, 0u);
    expect_change(NET + 100u, EMBED_FALSE, (embed_u8)(PLACES - 2u));
    expect_change(NET + 2u, EMBED_FALSE, (embed_u8)(PLACES - 1u));
    expect_no_change();
    // The first one comes back in the place of another before the caller looked. The removal comes in front of the row.
    learn(NET + 1u, 500, 1800u, 0u);
    expect_change(NET + 2u, EMBED_TRUE, 0u);
}

// sec 5.3: for a configured address, "no change is made to its preference level; there is no timer".
//
// RFC 1256 sec 5.1: "each host implementation must support a configurable list of default router addresses."
void test_a_configured_router_keeps_its_values(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, configure(NET + 1u, 3));
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    learn(NET + 1u, 9, 10u, 0u);
    learn(NET + 2u, 4, 1800u, 0u);
    expect_change(NET + 1u, EMBED_FALSE, 1u);
    expect_change(NET + 2u, EMBED_FALSE, 0u);
    learn(NET + 1u, NEVER, 0u, 0u);
    (void)at_time(IrdpHost.tick, 20000u, 0u);
    expect_no_change();
    // A new configure has new values, and it also takes over a router of an advertisement.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, configure(NET + 1u, 9));
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    expect_change(NET + 2u, EMBED_FALSE, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, configure(NET + 2u, 4));
    (void)at_time(IrdpHost.tick, 1800000u, 0u);
    expect_no_change();
    // The level 80000000 has a router for its own destinations alone.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, configure(NET + 1u, NEVER));
    expect_change(NET + 1u, EMBED_TRUE, 0u);
    expect_change(NET + 2u, EMBED_FALSE, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.forget));
    expect_no_change();
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(IrdpHost.forget));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, configure(0u, 0));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, configure(0xE0000001u, 0));
    IO->router_args.addr = NET + 2u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.forget));
    expect_change(NET + 2u, EMBED_TRUE, 0u);
    // A forget takes a configured one alone.
    learn(NET + 5u, 0, 1800u, 0u);
    IO->router_args.addr = NET + 5u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, call(IrdpHost.forget));
}

// A configured router takes the place of the worst one that came by an advertisement, and of no configured one.
void test_a_configured_router_comes_in_front_of_the_others(void)
{
    for (embed_u32 k = 0u; k < PLACES; k++)
    {
        learn(NET + 1u + k, 100, 1800u, 0u);
    }
    for (embed_u32 k = 0u; k < PLACES; k++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, configure(NET + 50u + k, -1));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, configure(NET + 90u, 100));
    learn(NET + 1u, 100, 1800u, 0u);
    for (embed_u32 k = 0u; k < PLACES; k++)
    {
        // The last place of equal routers is the worst one, so the list filled from there.
        expect_change(NET + 50u + (PLACES - 1u - k), EMBED_FALSE, (embed_u8)k);
    }
    expect_no_change();
}

// The changes as a caller writes them to the routing table, with the dead gateway detection of the table on top.
void test_the_wait_ends_at_each_step(void)
{
    // The first solicitation, one that waits for its build, and the next one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.start, 5000u, 0xFFFFFFFFu));
    TEST_ASSERT_EQUAL_UINT32(1000u, until(5000u));
    TEST_ASSERT_EQUAL_UINT32(0u, until(6000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.tick, 6000u, 0u));
    TEST_ASSERT_EQUAL_UINT32(0u, until(6000u));
    IO->build_args = (IrdpHostBuildArgs){.out = g_out, .cap = EMBED_SIZEOF(g_out)};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.build));
    TEST_ASSERT_EQUAL_UINT32(3000u, until(6000u));
    // A change, and then the end of the Lifetime that is the first one. A configured router has none.
    learn(NET + 1u, 5, 20u, 7000u);
    learn(NET + 2u, 6, 10u, 8000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, configure(NET + 3u, 1));
    TEST_ASSERT_EQUAL_UINT32(0u, until(8000u));
    for (IrdpHost.change(work); IO->status == IDEMIP_OK; IrdpHost.change(work))
    {
        // The head of the loop has each step.
    }
    TEST_ASSERT_EQUAL_UINT32(10000u, until(8000u));
    TEST_ASSERT_EQUAL_UINT32(1u, until(17999u));
    TEST_ASSERT_EQUAL_UINT32(0u, until(18000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(IrdpHost.tick, 18000u, 0u));
    expect_change(NET + 2u, EMBED_TRUE, 0u);
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    expect_change(NET + 3u, EMBED_FALSE, 1u);
    TEST_ASSERT_EQUAL_UINT32(9000u, until(18000u));
}

// RFC 1256 sec 5.3 has an address in the list where it is a neighbor. The router of an address that stays is one.
void test_a_router_goes_with_the_address_that_it_is_a_neighbor_of(void)
{
    g_cfg.count = 2u;
    const embed_u32 other = g_addrs[1].addr ^ 1u;
    learn(NET + 1u, 5, 1800u, 0u);
    learn(other, 4, 1800u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, configure(NET + 3u, 1));
    expect_change(NET + 1u, EMBED_FALSE, 0u);
    expect_change(other, EMBED_FALSE, 1u);
    expect_change(NET + 3u, EMBED_FALSE, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.renumber));
    expect_no_change();
    g_cfg.count = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.renumber));
    expect_change(other, EMBED_TRUE, 0u);
    expect_change(NET + 3u, EMBED_FALSE, 1u);
    expect_no_change();
    g_cfg.count = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.renumber));
    expect_change(NET + 1u, EMBED_TRUE, 0u);
    expect_change(NET + 3u, EMBED_FALSE, 0u);
    expect_no_change();
}

// RFC 1256 sec 2: "it is expected to choose from those router addresses that have the highest preference level"
void test_the_list_goes_to_the_routing_table(void)
{
    static embed_u8 *routes;
    idemip_test_borrow(&routes, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    Ip4Route.clear(routes);
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(routes);
    const embed_u32 want[] = {NET + 2u, NET + 1u, 0u};
    for (embed_u32 step = 0u; step < 3u; step++)
    {
        if (step == 0u)
        {
            learn(NET + 1u, 1, 1800u, 0u);
            learn(NET + 2u, 2, 1800u, 0u);
        }
        else
        {
            learn(want[step - 1u], 0, 0u, 0u);
        }
        for (IrdpHost.change(work); IO->status == IDEMIP_OK; IrdpHost.change(work))
        {
            table->add_args =
                (Ip4RouteAddArgs){.gw = IO->router, .metric = IO->rank, .flags = IDEMIP_IP4_ROUTE_F_GATEWAY};
            table->remove_args = (Ip4RouteRemoveArgs){.gw = IO->router};
            (IO->gone ? Ip4Route.remove : Ip4Route.add)(routes);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table->status);
        }
        table->lookup_args.dst = STRANGER;
        Ip4Route.lookup(routes);
        TEST_ASSERT_EQUAL_HEX32(want[step], table->path.next_hop);
    }
}

// A host starts with no address (sec 5.3). On a link of RFC 3927 it then gets one of 169.254/16, and so does its
// router.
void test_a_host_gets_its_first_address_after_the_bind(void)
{
    g_cfg = (IrdpHostCfg){.addresses = EMBED_NULL, .count = 0u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, call(IrdpHost.bind));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(IrdpHost.start, 0u, 0u));
    advert_of(&(Entry){.addr = 0xA9FE0105u}, 1u, 2u, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, receive(0u));
    expect_no_change();
    g_addrs[0] = (IrdpHostAddress){.addr = 0xA9FE0201u, .netmask = 0xFFFF0000u};
    g_cfg = (IrdpHostCfg){.addresses = g_addrs, .count = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, receive(0u));
    expect_change(0xA9FE0105u, EMBED_FALSE, 0u);
}
