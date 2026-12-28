// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for ra: the configuration and the timers of RFC 4861 sec 6.2, the options that a message carries, and the
// lifetimes of RFC 9096 sec 3.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/nd/ra.h"

#include "src/ip/ipv6_defines.h"
#include "src/nd/nat64.h"
#include "src/nd/rdnss.h"
#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_RA_BORROW + 16))
#define IO(w) IDEMIP_RA_IO(w)
#define RAND_MAX32 0xFFFFFFFFu // the draw that gives the longest interval

static embed_u8 *work_a;
static embed_u8 g_out[1280];
static embed_u8 g_msg[256];
static embed_word g_msg_len;
static IdemIpRaCfg g_cfg;

static const embed_u8 g_src[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static const embed_u8 g_peer[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
static const embed_u8 g_none[IDEMIP_IP6_ADDR_LEN] = {0};
static const embed_u8 g_mac[6] = {0x02, 0x00, 0x5E, 0x10, 0x20, 0x30};
static const embed_u8 g_pfx[2][IDEMIP_IP6_ADDR_LEN] = {{0x20, 0x01, 0x0D, 0xB8, 0, 1}, {0x20, 0x01, 0x0D, 0xB8, 0, 2}};

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_BYTES, idemip_owner_ra);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = IDEMIP_RA_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_RA_BORROW, .val = CANARY, .bytes = 16u);
    g_cfg = (IdemIpRaCfg){.mac = g_mac, .lifetime_s = 1800u};
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_RA_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work_a[i], "a write landed past IDEMIP_RA_BORROW");
    }
}

// --- the helpers ---------------------------------------------------------------

static IdemIpStatus bind(const IdemIpRaCfg *cfg)
{
    IO(work_a)->bind_args.cfg = cfg;
    Ra.bind(work_a);
    return IO(work_a)->status;
}

static IdemIpStatus at_time(void (*entry)(embed_u8 *), embed_u32 now_ms, embed_u32 rand)
{
    IO(work_a)->time_args.now_ms = now_ms;
    IO(work_a)->time_args.rand = rand;
    entry(work_a);
    return IO(work_a)->status;
}

static embed_u64 next_at(void)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->next_at);
}

static IdemIpStatus build_from(const embed_u8 *src, embed_word cap)
{
    IO(work_a)->build_args = (RaBuildArgs){.out = g_out, .src = src, .cap = cap};
    Ra.build(work_a);
    return IO(work_a)->status;
}

static IdemIpStatus build_cap(embed_word cap)
{
    return build_from(g_src, cap);
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.wait, now_ms, 0u));
    return IO(work_a)->until_ms;
}

static IdemIpStatus item(const RaItemArgs *args, embed_u32 now_ms)
{
    IO(work_a)->item_args = *args;
    return at_time(Ra.item_set, now_ms, RAND_MAX32);
}

static IdemIpStatus prefix_item(const embed_u8 *prefix, embed_u32 valid, embed_u32 preferred, embed_bool counts,
                                embed_u32 now)
{
    const RaItemArgs args = {.prefix = prefix,
                             .valid_s = valid,
                             .preferred_s = preferred,
                             .kind = IDEMIP_RA_PREFIX,
                             .len = 64u,
                             .on_link = EMBED_TRUE,
                             .autonomous = EMBED_TRUE,
                             .counts = counts};
    return item(&args, now);
}

// The interface advertises from @p now, and the call returns with the first message due.
static void to_due(embed_u32 now)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, now, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now + IDEMIP_RA_INITIAL_INTERVAL_MS, RAND_MAX32));
}

// Option number @p nth of a type in the built message, or EMBED_NULL.
static const embed_u8 *out_opt(embed_u8 type, embed_u32 nth)
{
    embed_u32 left = nth;
    for (embed_word at = IDEMIP_ICMP6_RA_HDR_LEN; at < IO(work_a)->len; at += (embed_word)(g_out[at + 1u] << 3))
    {
        TEST_ASSERT_NOT_EQUAL_MESSAGE(0u, g_out[at + 1u], "an option has a Length of 0");
        if (g_out[at] == type)
        {
            if (left == 0u)
            {
                return g_out + at;
            }
            left--;
        }
    }
    return EMBED_NULL;
}

static void msg_begin(embed_u8 type, embed_word hdr)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_msg, .val = 0, .bytes = EMBED_SIZEOF(g_msg));
    g_msg[0] = type;
    g_msg_len = hdr;
}

static embed_u8 *msg_opt(embed_u8 type, embed_u8 units)
{
    embed_u8 *const opt = g_msg + g_msg_len;
    opt[0] = type;
    opt[1] = units;
    g_msg_len += (embed_word)(units << 3);
    return opt;
}

static IdemIpStatus give(void (*entry)(embed_u8 *), const embed_u8 *src, embed_u32 now_ms, embed_u32 rand)
{
    IO(work_a)->msg_args = (RaMsgArgs){.msg = g_msg, .len = g_msg_len, .src = src, .hop_limit = 255u};
    return at_time(entry, now_ms, rand);
}

// --- the borrow and the configuration --------------------------------------------

void test_every_entry_refuses_a_null_and_an_unbound_borrow(void)
{
    void (*const entries[])(embed_u8 *) = {Ra.item_set, Ra.start, Ra.announce, Ra.stop,  Ra.solicit,
                                           Ra.check,    Ra.edge,  Ra.tick,     Ra.build, Ra.wait};
    Ra.bind(EMBED_NULL);
    for (embed_word i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](EMBED_NULL);
        IO(work_a)->status = IDEMIP_OK;
        entries[i](work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, IO(work_a)->until_ms);
}

void test_the_map_is_ordered_and_in_the_borrow(void)
{
    TEST_ASSERT_TRUE((embed_word)IDEMIP_RA_OFF_CTX >= EMBED_SIZEOF(RaIo));
    TEST_ASSERT_TRUE((embed_word)IDEMIP_RA_OFF_ITEMS > (embed_word)IDEMIP_RA_OFF_CTX);
    TEST_ASSERT_TRUE((embed_word)IDEMIP_RA_OFF_END <= (embed_word)IDEMIP_RA_BORROW);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_RA_OFF_ITEMS & (IDEMIP_ALIGN - 1u));
}

// The bounds of RFC 4861 sec 6.2.1, with the 65535 of RFC 8319 sec 4.
//
// RFC 4861 sec 6.2.1: "MUST be no less than 4 seconds and no greater than 1800 seconds."
// RFC 4861 sec 6.2.1: "MUST be no less than 3 seconds and no greater than .75 * MaxRtrAdvInterval."
// RFC 4861 sec 6.2.1: "MUST be no greater than 3,600,000 milliseconds (1 hour)."
// RFC 4861 sec 6.2.1: "MUST be either zero or between MaxRtrAdvInterval and 9000 seconds."
//
// RFC 8319 sec 3: "AdvDefaultLifetime MUST be set to a value greater than or equal to the selected MaxRtrAdvInterval."
void test_bind_holds_the_configuration_to_the_bounds_of_the_rfc(void)
{
    static const embed_u8 options[] = {31u, 1u, 0, 0, 0, 0, 0, 0};
    static const embed_u8 broken[] = {31u, 0u, 0, 0, 0, 0, 0, 0};
    static const embed_u8 large[IDEMIP_RA_OPTIONS_BYTES + 8u] = {31u, (IDEMIP_RA_OPTIONS_BYTES >> 3) + 1u};
    const IdemIpRaCfg good[] = {
        {.lifetime_s = 0u},
        {.max_interval_s = 4u, .min_interval_s = 3u, .lifetime_s = 4u},
        {.max_interval_s = 65535u, .lifetime_s = 65535u},
        {.reachable_ms = 3600000u, .mtu = 1280u, .preference = IDEMIP_ICMP6_PRF_LOW},
        {.options = options, .options_len = EMBED_SIZEOF(options)},
    };
    const IdemIpRaCfg bad[] = {
        {.max_interval_s = 3u},
        {.max_interval_s = 100u, .min_interval_s = 2u},
        {.max_interval_s = 100u, .min_interval_s = 76u},
        {.lifetime_s = 599u},
        {.reachable_ms = 3600001u},
        {.mtu = 1279u},
        {.preference = IDEMIP_ICMP6_PRF_RESERVED},
        {.preference = 4u},
        {.options = EMBED_NULL, .options_len = 8u},
        {.options = broken, .options_len = EMBED_SIZEOF(broken)},
        {.options = large, .options_len = EMBED_SIZEOF(large)},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(good) / EMBED_SIZEOF(good[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&good[i]));
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, bind(&bad[i]));
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.start, 0u, 0u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, bind(EMBED_NULL));
}

// --- the timers ------------------------------------------------------------------

// Sec 6.2.4: the first three messages come after 16 seconds at most, and then the interval is from MinRtrAdvInterval to
// MaxRtrAdvInterval, 198 and 600 seconds by default.
//
// RFC 4861 sec 6.2.2: "A router MUST NOT send Router Advertisements out any interface that is not an advertising
// interface."
// RFC 4861 sec 6.2.4: "if the randomly chosen interval is greater than MAX_INITIAL_RTR_ADVERT_INTERVAL, the timer
// SHOULD be set to MAX_INITIAL_RTR_ADVERT_INTERVAL instead."
// RFC 4861 sec 6.2.6: "unsolicited multicast advertisements MUST NOT be sent more frequently than indicated by
// MinRtrAdvInterval."
void test_the_first_messages_come_sooner_than_the_others(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.start, 0u, 0u));
    TEST_ASSERT_EQUAL_UINT64(16000u, next_at());
    embed_u32 now = 0u;
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_UINT64(now + 16000u, next_at());
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, now + 15999u, RAND_MAX32));
        now += 16000u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now, (i == 2u) ? 0u : RAND_MAX32));
        TEST_ASSERT_TRUE(IO(work_a)->owed);
    }
    TEST_ASSERT_EQUAL_UINT64(now + 198000u, next_at());
    now += 198000u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64(now + 600000u, next_at());
}

// Sec 6.2.1: MinRtrAdvInterval is .33 of the other from 9 seconds up, and .75 of it below (RFC 4861 erratum 3154). It
// is 3 seconds at least.
void test_the_default_least_interval_goes_with_the_greatest(void)
{
    static const embed_u16 max_s[] = {4u, 8u, 9u, 12u, 30u};
    static const embed_u32 min_ms[] = {3000u, 6000u, 3000u, 3000u, 9000u};
    for (embed_word i = 0u; i < 5u; i++)
    {
        const IdemIpRaCfg cfg = {.max_interval_s = max_s[i]};
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&cfg));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, 0u));
        TEST_ASSERT_EQUAL_UINT64(min_ms[i], next_at());
    }
    const IdemIpRaCfg cfg = {.max_interval_s = 10u, .min_interval_s = 7u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, 0u));
    TEST_ASSERT_EQUAL_UINT64(7000u, next_at());
}

// Sec 6.2.6: the answer comes within half a second. Within 3 seconds of the last message, it comes after those 3
// seconds and the delay. A message that is due sooner is the answer.
//
// RFC 4861 sec 6.2.6: "In all cases, Router Advertisements sent in response to a Router Solicitation MUST be delayed by
// a random time between 0 and MAX_RA_DELAY_TIME seconds."
// RFC 4861 sec 6.2.6: "consecutive Router Advertisements sent to the all-nodes multicast address MUST be rate limited
// to no more than one advertisement every MIN_DELAY_BETWEEN_RAS seconds."
void test_a_solicitation_is_answered_within_the_limits(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give(Ra.solicit, g_peer, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_none, 1000u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64(1500u, next_at());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_peer, 1100u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(1500u, next_at(), "a second solicitation moved the answer");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 1500u, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_peer, 1600u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64(5000u, next_at());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 5000u, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_peer, 9000u, 0u));
    TEST_ASSERT_EQUAL_UINT64(9000u, next_at());
}

// Sec 6.1.1, each check but that of the Checksum. RFC 4861 sec 6.1.1: "A router MUST silently discard any received
// Router Solicitation messages that do not satisfy all of the following validity checks".
void test_a_solicitation_that_the_rfc_discards_is_refused(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, 0u));
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN);
    (void)msg_opt(IDEMIP_ICMP6_ND_OPT_NONCE, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_none, 0u, 0u));
    (void)msg_opt(IDEMIP_ICMP6_ND_OPT_SLLA, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_peer, 0u, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, give(Ra.solicit, g_none, 0u, 0u), "the source :: came with its address");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give(Ra.solicit, EMBED_NULL, 0u, 0u));
    IO(work_a)->msg_args.src = g_peer;
    IO(work_a)->msg_args.hop_limit = 254u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.solicit, 0u, 0u));
    IO(work_a)->msg_args.hop_limit = 255u;
    IO(work_a)->msg_args.len = 7u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.solicit, 0u, 0u));
    IO(work_a)->msg_args.msg = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.solicit, 0u, 0u));
    g_msg[1] = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give(Ra.solicit, g_peer, 0u, 0u));
    g_msg[1] = 0u;
    g_msg[0] = (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give(Ra.solicit, g_peer, 0u, 0u));
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN);
    g_msg_len += 8u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, give(Ra.solicit, g_peer, 0u, 0u), "an option with a Length of 0 passed");
}

// Sec 6.2.5: three final messages with a Router Lifetime of 0, 3 seconds apart, and then nothing.
void test_a_router_that_stops_tells_its_hosts(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.stop, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 7200u, 3600u, EMBED_FALSE, 0u));
    to_due(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.stop, 16500u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_RA_CEASING, IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, build_cap(EMBED_SIZEOF(g_out)),
                                  "the message from before the stop went out");
    for (embed_u32 now = 19000u; now <= 25000u; now += 3000u)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, now - 1u, 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now, 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
        TEST_ASSERT_EQUAL_UINT16(0u, icmp6_nd.ra_lifetime(g_out));
        TEST_ASSERT_EQUAL_UINT(24u, IO(work_a)->len);
        TEST_ASSERT_FALSE(IO(work_a)->owed);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 28000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_RA_IDLE, IO(work_a)->state);

    // A long time after the last message, the first final one is due at once. A router that sent none is idle at once.
    to_due(30000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.stop, 60000u, 0u));
    TEST_ASSERT_EQUAL_UINT64(60000u, next_at());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 60000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.stop, 60001u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_RA_IDLE, IO(work_a)->state);
}

// RFC 4191 sec 4: a router that ceases "SHOULD also set the Route Lifetime to zero in all Route Information Options".
// The other items stay out of the final messages, and each item is in the list for the next start.
void test_a_router_that_stops_takes_its_routes_back(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 7200u, 3600u, EMBED_FALSE, 0u));
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        const RaItemArgs route = {.prefix = g_pfx[i],
                                  .valid_s = 1800u,
                                  .kind = IDEMIP_RA_ROUTE,
                                  .len = 64u,
                                  .preference = (embed_u8)IDEMIP_ICMP6_PRF_HIGH};
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&route, 0u));
    }
    to_due(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.stop, 20000u, 0u));
    for (embed_u32 now = 20000u; now <= 26000u; now += 3000u)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now, 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
        TEST_ASSERT_FALSE(IO(work_a)->owed);
        TEST_ASSERT_EQUAL_UINT16(0u, icmp6_nd.ra_lifetime(g_out));
        TEST_ASSERT_NULL_MESSAGE(out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 0u), "a final message has a prefix");
        for (embed_u32 i = 0u; i < 2u; i++)
        {
            // Explicit cast narrows the read to its width.
            const embed_u8 *const route = out_opt(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, i);
            TEST_ASSERT_NOT_NULL_MESSAGE(route, "a final message does not have a route");
            TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[i], route + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX, 8u);
            TEST_ASSERT_EQUAL_UINT32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                               .src = route + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME,
                                                               .width = MMGR_ENDIAN_32));
        }
    }
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 29000u, 0u));
    to_due(30000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_NOT_NULL(out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 0u));
    TEST_ASSERT_EQUAL_UINT32(1800u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                          .src = out_opt(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, 1u) +
                                                                 IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME,
                                                          .width = MMGR_ENDIAN_32));
}

// Sec 6.2.4: "The information contained in Router Advertisements may change through actions of system management."
void test_a_change_goes_out_soon(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.announce, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, RAND_MAX32));
    embed_u32 now = 0u;
    for (embed_u32 i = 0u; i < 4u; i++)
    {
        now = (embed_u32)next_at();
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now, RAND_MAX32));
    }
    TEST_ASSERT_EQUAL_UINT64(now + 600000u, next_at());
    g_cfg.managed = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.announce, now, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64(now + 16000u, next_at());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.announce, now + 1000u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(now + 16000u, next_at(), "a second change moved the message back");
    g_cfg.lifetime_s = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, at_time(Ra.announce, now, RAND_MAX32));
}

// --- the message -------------------------------------------------------------------

// Sec 6.2.3, each field from the configuration, and the Checksum of the whole message.
//
// RFC 4861 sec 4.2: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.6.4: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 6.2.1: "A router MUST allow for the following conceptual variables to be configured by system
// management."
// RFC 4191 sec 2.2: "If the Router Lifetime is zero, the preference value MUST be set to (00) by the sender and MUST be
// ignored by the receiver."
void test_the_message_has_each_field_of_the_configuration(void)
{
    static const embed_u8 options[] = {31u, 1u, 9u, 9u, 9u, 9u, 9u, 9u};
    g_cfg = (IdemIpRaCfg){.mac = g_mac,
                          .options = options,
                          .options_len = EMBED_SIZEOF(options),
                          .reachable_ms = 30000u,
                          .retrans_ms = 1000u,
                          .mtu = 1500u,
                          .lifetime_s = 1800u,
                          .cur_hop = 64u,
                          .preference = IDEMIP_ICMP6_PRF_HIGH,
                          .managed = EMBED_TRUE,
                          .other = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_cap(EMBED_SIZEOF(g_out)));
    to_due(0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, build_cap(47u), "a buffer with no room for an item was taken");
    // Explicit cast narrows the read to its width.
    IO(work_a)->build_args = (RaBuildArgs){.out = EMBED_NULL, .src = g_src, .cap = EMBED_SIZEOF(g_out)};
    Ra.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT(40u, IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ROUTER_ADVERT, g_out[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, g_out[1]);
    TEST_ASSERT_EQUAL_UINT8(64u, icmp6_nd.ra_cur_hop(g_out));
    TEST_ASSERT_EQUAL_HEX8(0xC8u, icmp6_nd.ra_flags(g_out));
    TEST_ASSERT_EQUAL_UINT16(1800u, icmp6_nd.ra_lifetime(g_out));
    TEST_ASSERT_EQUAL_UINT32(30000u, icmp6_nd.ra_reachable(g_out));
    TEST_ASSERT_EQUAL_UINT32(1000u, icmp6_nd.ra_retrans(g_out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac, out_opt(IDEMIP_ICMP6_ND_OPT_SLLA, 0u) + 2, 6u);
    TEST_ASSERT_EQUAL_HEX16(0u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = out_opt(IDEMIP_ICMP6_ND_OPT_MTU, 0u) + 2,
                                                      .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_UINT32(1500u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                          .src = out_opt(IDEMIP_ICMP6_ND_OPT_MTU, 0u) + 4,
                                                          .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(options, out_opt(31u, 0u), EMBED_SIZEOF(options));
    TEST_ASSERT_EQUAL_HEX8(0xFFu, IO(work_a)->dst[0]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, IO(work_a)->dst[1]);
    TEST_ASSERT_EQUAL_HEX8(0x01u, IO(work_a)->dst[15]);
    TEST_ASSERT_EQUAL_HEX16_MESSAGE(0u, icmp6_build.cksum_compute(g_out, IO(work_a)->len, g_src, IO(work_a)->dst),
                                    "the Checksum does not hold");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, build_cap(EMBED_SIZEOF(g_out)), "one message was built twice");

    // RFC 4191 sec 2.2: with a Router Lifetime of zero the preference is (00). With no link-layer address the option
    // goes.
    g_cfg.lifetime_s = 0u;
    g_cfg.mac = EMBED_NULL;
    g_cfg.options_len = 0u;
    g_cfg.mtu = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 40000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_HEX8(0xC0u, icmp6_nd.ra_flags(g_out));
    TEST_ASSERT_EQUAL_UINT(16u, IO(work_a)->len);
}

// Two names, and three octets of padding. The lifetime is three times the greatest interval of 600 seconds, or the one
// of the configuration, and no more than the largest of the configuration.
//
// RFC 8106 sec 5.2: "One or more domain names of the DNSSL that MUST be encoded as described in Section 3.1 of
// [RFC1035]." RFC 8106 sec 5.2: "the remaining octets other than the encoding parts of the domain name representations
// MUST be padded with zeros." RFC 8106 sec 5.2: "Lifetime SHOULD by default be at least 3 * MaxRtrAdvInterval." RFC
// 8106 sec 5.2: "A value of zero means that the DNSSL domain names MUST no longer be used." RFC 7084 sec 4.3: "The IPv6
// CE router MUST support providing DNS information in the Router Advertisement Recursive DNS Server (RDNSS) and DNS
// Search List options."
// RFC 8106 sec 5.2: "the size of this field MUST be a multiple of 8 octets"
void test_the_search_list_goes_out_as_its_option(void)
{
#if IDEMIP_ENABLE_RA_SEARCH_LIST
    static const embed_u8 names[] = {3u, 'l', 'a', 'n', 7u,  'e', 'x', 'a', 'm', 'p', 'l', 'e',
                                     0u, 4u,  'h', 'o', 'm', 'e', 4u,  'a', 'r', 'p', 'a', 0u};
    static const embed_u8 options[] = {200u, 1u, 9u, 9u, 9u, 9u, 9u, 9u};
    static const embed_u32 want[4] = {1800u, 7200u, 5000u, 0u};
    for (unsigned i = 0u; i < 4u; i++)
    {
        // Explicit cast narrows the read to its width.
        g_cfg.options = options;
        g_cfg.options_len = EMBED_SIZEOF(options);
        g_cfg.search = names;
        g_cfg.search_len = EMBED_SIZEOF(names) - ((i == 0u) ? 11u : 0u);
        g_cfg.search_s = (i == 0u) ? 0u : 7200u;
        g_cfg.valid_max_s = (i == 0u) ? 0u : ((i == 2u) ? 5000u : 9000u);
        g_cfg.search_ended = (embed_bool)(i == 3u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
        to_due(0u);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xA5, .bytes = EMBED_SIZEOF(g_out));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
        TEST_ASSERT_NOT_NULL(out_opt(200u, 0u));
        const embed_u8 *const option = out_opt(31u, 0u);
        TEST_ASSERT_NOT_NULL(option);
        TEST_ASSERT_EQUAL_UINT8((i == 0u) ? 3u : 4u, option[1]);
        TEST_ASSERT_EQUAL_HEX16(
            0u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 2, .width = MMGR_ENDIAN_16));
        TEST_ASSERT_EQUAL_UINT32(
            want[i], (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 4, .width = MMGR_ENDIAN_32));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(names, option + 8, g_cfg.search_len);
        for (embed_word at = 8u + g_cfg.search_len; at < (embed_word)option[1] << 3; at++)
        {
            TEST_ASSERT_EQUAL_HEX8(0u, option[at]);
        }
        TEST_ASSERT_EQUAL_HEX16(0u, icmp6_build.cksum_compute(g_out, IO(work_a)->len, g_src, IO(work_a)->dst));
    }
#endif
}

// RFC 1035 sec 3.1 has 63 octets for a label and 255 for a name.
//
// RFC 8106 sec 5.2: "the domain names MUST NOT be encoded in the compressed form described in Section 4.1.4 of
// [RFC1035]."
void test_a_search_list_that_is_not_valid_is_refused(void)
{
    static const embed_u8 good[] = {1u, 'a', 0u};
    static const embed_u8 no_end[] = {1u, 'a'};
    static const embed_u8 past_end[] = {5u, 'a', 0u};
    static const embed_u8 no_label[] = {0u};
    static const embed_u8 second[] = {1u, 'a', 0u, 0u};
    static const embed_u8 pointer[] = {1u, 'a', 0xC0u, 0u};
    static embed_u8 large[IDEMIP_RA_OPTIONS_BYTES];
    static const embed_u8 options[8] = {200u, 1u};
    const struct
    {
        const embed_u8 *names;
        embed_word len;
        embed_word options_len;
        embed_bool ok;
    } list[] = {
        {good, EMBED_SIZEOF(good), 0u, EMBED_TRUE},
        {EMBED_NULL, 3u, 0u, EMBED_FALSE},
        {no_end, EMBED_SIZEOF(no_end), 0u, EMBED_FALSE},
        {past_end, EMBED_SIZEOF(past_end), 0u, EMBED_FALSE},
        {no_label, EMBED_SIZEOF(no_label), 0u, EMBED_FALSE},
        {second, EMBED_SIZEOF(second), 0u, EMBED_FALSE},
        {pointer, EMBED_SIZEOF(pointer), 0u, EMBED_FALSE},
        {good, MMGR_WORD_MAX, 0u, EMBED_FALSE},
        {large, IDEMIP_RA_OPTIONS_BYTES - 8u, 0u, EMBED_TRUE},
        {large, IDEMIP_RA_OPTIONS_BYTES - 8u, 8u, EMBED_FALSE},
        {large, IDEMIP_RA_OPTIONS_BYTES, 0u, EMBED_FALSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(list) / EMBED_SIZEOF(list[0]); i++)
    {
        // Names of one label of one octet fill the large one. The first has one octet more where the count is odd.
        const embed_word fill = (list[i].names == large) ? list[i].len : 0u;
        for (embed_word at = 0u; at < fill;)
        {
            const embed_word label = ((fill - at) % 3u == 0u) ? 1u : 2u;
            large[at] = (embed_u8)label;
            EMBED_CALL(memor.set, MemoriaCfg, .dst = large + at + 1u, .val = 'a', .bytes = label);
            large[at + 1u + label] = 0u;
            at = (embed_word)(at + (label + 2u));
        }
        const IdemIpRaCfg cfg = {
            .options = options, .options_len = list[i].options_len, .search = list[i].names, .search_len = list[i].len};
        TEST_ASSERT_EQUAL_INT((IDEMIP_ENABLE_RA_SEARCH_LIST && list[i].ok) ? IDEMIP_OK : IDEMIP_ERR, bind(&cfg));
    }
}

// The caller's options can be too long for a buffer that has room for an item.
void test_a_buffer_with_no_room_for_the_first_options_is_refused(void)
{
    static embed_u8 options[64] = {31u, 8u};
    g_cfg.options = options;
    g_cfg.options_len = EMBED_SIZEOF(options);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    to_due(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_cap(87u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(88u));
}

// RFC 4861 sec 4.2 has the source as "the link-local address assigned to the interface from which this message is
// sent". The address is the one of the send, because an interface can get another one after a duplicate.
void test_the_source_of_a_message_is_a_link_local_address(void)
{
    static const embed_u8 global[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01};
    static const embed_u8 site[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0xC0};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    to_due(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_from(EMBED_NULL, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_from(global, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_from(site, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_TRUE(IO(work_a)->owed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_from(g_peer, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_HEX16(0u, icmp6_build.cksum_compute(g_out, IO(work_a)->len, g_peer, IO(work_a)->dst));
}

// A configuration that a bind refuses gives no message, also where the caller changed it after the bind.
void test_a_message_with_a_configuration_that_is_not_valid_does_not_go(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    to_due(0u);
    g_cfg.lifetime_s = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->owed, "the message waits for a build that never works");
    g_cfg.lifetime_s = 1800u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 40000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
}

// The wait ends when the next message is due, and a message that is due has none.
void test_the_wait_ends_with_the_next_message(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_TIMEOUT_FOREVER, wait_at(0u), "the interface does not advertise");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 1000u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_RA_INITIAL_INTERVAL_MS, wait_at(1000u));
    TEST_ASSERT_EQUAL_UINT32(1u, wait_at(999u + IDEMIP_RA_INITIAL_INTERVAL_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 1000u + IDEMIP_RA_INITIAL_INTERVAL_MS, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, wait_at(1000u + IDEMIP_RA_INITIAL_INTERVAL_MS), "a message waits for a build");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_RA_INITIAL_INTERVAL_MS, wait_at(1000u + IDEMIP_RA_INITIAL_INTERVAL_MS));
    // The final messages have the least time between them.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.stop, 1000u + IDEMIP_RA_INITIAL_INTERVAL_MS, 0u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_RA_MIN_DELAY_MS, wait_at(1000u + IDEMIP_RA_INITIAL_INTERVAL_MS));
}

// One item of each kind, with the fields of RFC 4861 sec 4.6.2, RFC 4191 sec 2.3, RFC 8106 sec 5.1 and RFC 8781 sec 4.
//
// RFC 4861 sec 4.6.2: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.6.2: "The bits in the prefix after the prefix length are reserved and MUST be initialized to zero by
// the sender and ignored by the receiver."
// RFC 7084 sec 4.3: "The IPv6 CE router MUST support providing DNS information in the Router Advertisement Recursive
// DNS Server (RDNSS) and DNS Search List options."
// RFC 8781 sec 4: "The sender MUST set the length to 2."
// RFC 8781 sec 4.1: "Router vendors SHOULD allow administrators to specify nonzero lifetime values that are not
// divisible by 8."
// RFC 8781 sec 4.1: "the router SHOULD round the provided value up to the nearest integer that is divisible by 8 and
// smaller than 65536"
// RFC 8781 sec 4.1: "is less than 8, then the Scaled Lifetime field SHOULD be set to 1."
// RFC 4191 sec 2.3: "They MUST be initialized to zero by the sender and MUST be ignored by the receiver."
void test_each_kind_of_item_goes_out_as_its_option(void)
{
    static const embed_u8 long_route[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0xAB, 0xFF, 0xFF};
    static const embed_u8 server[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53};
    const RaItemArgs args[] = {
        {.prefix = g_pfx[0],
         .valid_s = 7200u,
         .preferred_s = 3600u,
         .kind = IDEMIP_RA_PREFIX,
         .len = 64u,
         .on_link = EMBED_TRUE},
        {.prefix = g_none, .valid_s = 100u, .kind = IDEMIP_RA_ROUTE, .preference = IDEMIP_ICMP6_PRF_LOW},
        {.prefix = g_pfx[1], .valid_s = 200u, .kind = IDEMIP_RA_ROUTE, .len = 48u},
        {.prefix = long_route,
         .valid_s = 300u,
         .kind = IDEMIP_RA_ROUTE,
         .len = 73u,
         .preference = IDEMIP_ICMP6_PRF_HIGH},
        {.prefix = server, .valid_s = 400u, .kind = IDEMIP_RA_DNS},
        {.prefix = g_pfx[1], .valid_s = 9u, .kind = IDEMIP_RA_NAT64, .len = 64u},
        {.prefix = g_pfx[1], .valid_s = IDEMIP_RA_INFINITY, .kind = IDEMIP_RA_NAT64, .len = 96u},
        {.prefix = g_pfx[0], .valid_s = 1u, .kind = IDEMIP_RA_NAT64, .len = 96u},
    };
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    for (embed_word i = 0u; i < EMBED_SIZEOF(args) / EMBED_SIZEOF(args[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args[i], 0u));
        TEST_ASSERT_EQUAL_UINT8(i, IO(work_a)->entry);
        TEST_ASSERT_EQUAL_UINT8(i + 1u, IO(work_a)->items);
    }
    // Explicit cast narrows the read to its width.
    to_due(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    const embed_u8 *opt = out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 0u);
    TEST_ASSERT_EQUAL_UINT8(4u, opt[1]);
    TEST_ASSERT_EQUAL_UINT8(64u, opt[2]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, opt[3]);
    TEST_ASSERT_EQUAL_UINT32(
        7200u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(
        3600u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 8, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(
        0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 12, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[0], opt + 16, 16u);

    static const embed_u8 units[3] = {1u, 2u, 3u};
    static const embed_u8 flags[3] = {0x18u, 0x00u, 0x08u};
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        // Explicit cast narrows the read to its width.
        opt = out_opt(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, i);
        TEST_ASSERT_EQUAL_UINT8(units[i], opt[1]);
        TEST_ASSERT_EQUAL_UINT8(args[i + 1u].len, opt[2]);
        TEST_ASSERT_EQUAL_HEX8(flags[i], opt[3]);
        TEST_ASSERT_EQUAL_UINT32((i + 1u) * 100u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 4,
                                                                        .width = MMGR_ENDIAN_32));
    }
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x80u, opt[17], "a bit past the length of the prefix went out");
    TEST_ASSERT_EQUAL_HEX8(0u, opt[18]);

    opt = out_opt(IDEMIP_RDNSS_OPT_TYPE, 0u);
    TEST_ASSERT_EQUAL_UINT8(3u, opt[1]);
    TEST_ASSERT_EQUAL_UINT32(
        400u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(server, opt + 8, 16u);

    // 9 seconds round up to 16, and the greatest Scaled Lifetime is 65528 seconds.
    TEST_ASSERT_EQUAL_HEX16(16u | 1u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                            .src = out_opt(IDEMIP_NAT64_OPT_TYPE, 0u) + 2,
                                                            .width = MMGR_ENDIAN_16));
    opt = out_opt(IDEMIP_NAT64_OPT_TYPE, 1u);
    TEST_ASSERT_EQUAL_UINT8(2u, opt[1]);
    TEST_ASSERT_EQUAL_HEX16(
        65528u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 2, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx[1], opt + 4, 12u);
    // A lifetime below 8 seconds has the Scaled Lifetime 1.
    TEST_ASSERT_EQUAL_HEX16(1u << 3u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                            .src = out_opt(IDEMIP_NAT64_OPT_TYPE, 2u) + 2,
                                                            .width = MMGR_ENDIAN_16));
}

// Sec 6.2.3: "multiple advertisements can be sent, each containing a subset of the options." Together they have each
// prefix once, and the first alone has the link-layer address.
//
// RFC 4861 sec 6.2.3: "when responding to a Router Solicitation or while sending the first few initial unsolicited
// advertisements, a router SHOULD include all options so that all information (e.g., prefixes) is propagated quickly
// during system initialization."
// RFC 4861 sec 9: "When adding options to an ND packet, a node MUST NOT exceed the link MTU."
void test_the_items_that_do_not_fit_go_in_more_messages(void)
{
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    for (embed_u8 i = 0u; i < IDEMIP_RA_ITEMS; i++)
    {
        prefix[7] = i;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(prefix, 7200u, 3600u, EMBED_FALSE, 0u));
    }
    prefix[7] = 0xEEu;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, prefix_item(prefix, 7200u, 3600u, EMBED_FALSE, 0u));
    to_due(0u);
    embed_u32 seen = 0u;
    embed_u32 messages = 0u;
    do
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(80u));
        TEST_ASSERT_TRUE(IO(work_a)->len <= 80u);
        TEST_ASSERT_EQUAL_UINT16(1800u, icmp6_nd.ra_lifetime(g_out));
        TEST_ASSERT_EQUAL_INT(messages == 0u, out_opt(IDEMIP_ICMP6_ND_OPT_SLLA, 0u) != EMBED_NULL);
        for (embed_u32 i = 0u; out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, i) != EMBED_NULL; i++)
        {
            TEST_ASSERT_EQUAL_HEX8(seen, out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, i)[23]);
            seen++;
        }
        messages++;
    } while (IO(work_a)->owed);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_RA_ITEMS, seen);
    TEST_ASSERT_EQUAL_UINT32(1u + (IDEMIP_RA_ITEMS / 2u), messages);
}

// RFC 4861 sec 4.6.2: "the value of this field MUST NOT exceed the Valid Lifetime field to avoid preferring addresses
// that are no longer valid."
//
// RFC 4861 sec 4.6.2: "A router SHOULD NOT send a prefix option for the link-local prefix and a host SHOULD ignore such
// a prefix option."
// RFC 4861 sec 6.2.1: "The link-local prefix SHOULD NOT be included in the list of advertised prefixes."
// RFC 4861 sec 6.2.1: "This value MUST NOT be larger than AdvValidLifetime."
// RFC 4191 sec 2.1: "10 Reserved - MUST NOT be sent"
void test_an_item_that_no_message_can_carry_is_refused(void)
{
    const RaItemArgs bad[] = {
        {.prefix = EMBED_NULL, .valid_s = 100u, .kind = IDEMIP_RA_PREFIX, .len = 64u},
        {.prefix = g_pfx[0], .valid_s = 100u, .kind = IDEMIP_RA_PREFIX, .len = 129u},
        {.prefix = g_pfx[0], .valid_s = 100u, .preferred_s = 101u, .kind = IDEMIP_RA_PREFIX, .len = 64u},
        {.prefix = g_src, .valid_s = 100u, .kind = IDEMIP_RA_PREFIX, .len = 64u},
        {.prefix = g_pfx[0], .valid_s = 100u, .kind = IDEMIP_RA_ROUTE, .len = 129u},
        {.prefix = g_pfx[0], .valid_s = 100u, .kind = IDEMIP_RA_ROUTE, .preference = IDEMIP_ICMP6_PRF_RESERVED},
        {.prefix = g_pfx[0], .valid_s = 100u, .kind = IDEMIP_RA_ROUTE, .preference = 4u},
        {.prefix = g_pfx[0], .valid_s = 100u, .kind = IDEMIP_RA_NAT64, .len = 72u},
        {.prefix = g_pfx[0], .valid_s = 100u, .kind = IDEMIP_RA_KINDS, .len = 64u},
    };
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, item(&bad[i], 0u));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_RA_NONE, IO(work_a)->entry);
    }
}

// A prefix that is not on the link and makes no address still tells the hosts of its router.
//
// RFC 8028 sec 2.1: "A router SHOULD be able to send such a PIO"
void test_a_prefix_with_neither_flag_goes_out(void)
{
    const RaItemArgs args = {
        .prefix = g_pfx[0], .valid_s = 7200u, .preferred_s = 3600u, .kind = IDEMIP_RA_PREFIX, .len = 64u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[1], 7200u, 3600u, EMBED_FALSE, 0u));
    to_due(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_HEX8(0u, out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 0u)[3]);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 1u)[3]);
}

// The bits past the Prefix Length do not make another route. The last values go out.
//
// RFC 4191 sec 2.3: "Routers MUST NOT include two Route Information Options with the same Prefix and Prefix Length in
// the same Router Advertisement."
void test_a_route_goes_out_one_time(void)
{
    static const embed_u8 host_bits[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0x05, 0, 0,
                                                            0,    0,    0,    0,    0, 0,    0, 1};
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = prefix, .src = host_bits, .bytes = IDEMIP_IP6_ADDR_LEN);
    prefix[15] = 0u;
    const RaItemArgs args[] = {
        {.prefix = prefix, .valid_s = 100u, .kind = IDEMIP_RA_ROUTE, .len = 48u},
        {.prefix = host_bits,
         .valid_s = 200u,
         .kind = IDEMIP_RA_ROUTE,
         .len = 48u,
         .preference = IDEMIP_ICMP6_PRF_HIGH},
        {.prefix = prefix, .valid_s = 300u, .kind = IDEMIP_RA_ROUTE, .len = 56u},
    };
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    for (embed_word i = 0u; i < EMBED_SIZEOF(args) / EMBED_SIZEOF(args[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args[i], 0u));
    }
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->items);
    to_due(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    const embed_u8 *const first = out_opt(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, 0u);
    TEST_ASSERT_NOT_NULL(first);
    TEST_ASSERT_EQUAL_UINT8(48u, first[2]);
    TEST_ASSERT_EQUAL_HEX8(0x08u, first[3]);
    const embed_u8 *const second = out_opt(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, 1u);
    TEST_ASSERT_NOT_NULL(second);
    TEST_ASSERT_EQUAL_UINT8(56u, second[2]);
    TEST_ASSERT_NULL(out_opt(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, 2u));
}

// --- RFC 9096 ------------------------------------------------------------------------

static void expect_lifetimes(embed_u32 now_ms, embed_u32 valid, embed_u32 preferred)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now_ms, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    const embed_u8 *const opt = out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 0u);
    TEST_ASSERT_NOT_NULL(opt);
    TEST_ASSERT_EQUAL_UINT32(
        valid, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(
        preferred, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 8, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8(0xC0u, opt[3]);
}

// Sec 3.3: the lifetimes "MUST NOT span past the remaining preferred and valid lifetimes" of the delegated prefix, and
// sec 3.4 holds them to ND_VALID_LIMIT and ND_PREFERRED_LIMIT. At its end the prefix leaves the messages.
//
// RFC 9096 sec 3: "CE routers MUST NOT advertise prefixes via SLAAC or assign addresses or delegate prefixes via DHCPv6
// on the LAN side using lifetimes that exceed the remaining lifetimes of the corresponding prefixes learned on the WAN
// side via DHCPv6-PD."
// RFC 9096 sec 3: "CE routers SHOULD advertise capped SLAAC option lifetimes"
// RFC 9096 sec 3.3: "advertised in PIOs by the CE router MUST be dynamically adjusted such that they never span past
// the remaining preferred and valid lifetimes of the corresponding prefixes delegated via DHCPv6-PD on the WAN side."
// RFC 9096 sec 3.4: "CE routers SHOULD override the default lifetime values of Neighbor Discovery options that depend
// in any way on changes in the prefix employed for address configuration on the LAN side"
// RFC 9096 sec 3.4: "CE routers SHOULD also set the PIO"
// RFC 9096 sec 3.4: "SHOULD be set to the lesser of the longest remaining valid lifetime of a prefix (leased via DHCPv6
// on the WAN side) and ND_VALID_LIMIT"
// RFC 9096 sec 3.4: "CE routers SHOULD use shorter values for the"
void test_the_lifetimes_of_a_delegated_prefix_run_down(void)
{
    g_cfg.valid_max_s = IDEMIP_RA_VALID_LIMIT_S;
    g_cfg.preferred_max_s = IDEMIP_RA_PREFERRED_LIMIT_S;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 10000u, 6000u, EMBED_TRUE, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, RAND_MAX32));
    expect_lifetimes(16000u, 5400u, 2700u);
    expect_lifetimes(5000000u, 5000u, 1000u);
    expect_lifetimes(5999001u, 4000u, 0u);
    expect_lifetimes(6700000u, 3300u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 10000000u, 0u));
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->items);

    // A prefix with no end keeps its lifetimes, up to the limit.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          prefix_item(g_pfx[0], IDEMIP_RA_INFINITY, IDEMIP_RA_INFINITY, EMBED_TRUE, 10000000u));
    expect_lifetimes(20000000u, 5400u, 2700u);
    // The seconds of a long lifetime are exact.
    g_cfg.valid_max_s = 0u;
    g_cfg.preferred_max_s = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 2592000u, 604800u, EMBED_TRUE, 20000000u));
    expect_lifetimes(30000000u, 2582000u, 594800u);
    // The preferred lifetime is never past the valid one.
    g_cfg.valid_max_s = 100u;
    expect_lifetimes(40000000u, 100u, 100u);
}

// Sec 3.5: a stale prefix goes out with both lifetimes at 0 and its flags as they were, until no host can hold it.
//
// RFC 9096 sec 3: "CE routers MUST signal stale configuration information as specified in Section 3.5."
// RFC 9096 sec 3.5: "MUST be performed for at least the"
// RFC 9096 sec 3.5: "The CE router MUST advertise this information with unsolicited Router Advertisement messages"
void test_a_stale_prefix_goes_out_until_no_host_holds_it(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 1000u, 500u, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, RAND_MAX32));
    expect_lifetimes(16000u, 1000u, 500u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 0u, 0u, EMBED_FALSE, 17000u));
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(32000u, next_at(), "the change did not wait for the message that is due");
    expect_lifetimes(1000000u, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 1015999u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->items);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 1016000u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->items);

    // The prefix that a host holds for ever goes out for ever. A new lifetime brings it back.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          prefix_item(g_pfx[0], IDEMIP_RA_INFINITY, IDEMIP_RA_INFINITY, EMBED_FALSE, 1016000u));
    expect_lifetimes(1100000u, IDEMIP_RA_INFINITY, IDEMIP_RA_INFINITY);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 0u, 0u, EMBED_FALSE, 1100000u));
    expect_lifetimes(2000000000u, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 1000u, 500u, EMBED_FALSE, 2000000000u));
    expect_lifetimes(2000100000u, 1000u, 500u);
}

// Sec 3.5 has this "after bootstrapping" also. The caller gives the prefix that its storage has, with the time that a
// host can hold it, or with none for the greatest lifetime of the configuration.
void test_a_stale_prefix_from_before_a_restart_goes_out(void)
{
    RaItemArgs args = {.prefix = g_pfx[0],
                       .hold_s = 100u,
                       .kind = IDEMIP_RA_PREFIX,
                       .len = 64u,
                       .on_link = EMBED_TRUE,
                       .autonomous = EMBED_TRUE};
    static const embed_u32 limit[] = {0u, 5400u, 0u};
    static const embed_u32 held[] = {100u, 5400u, IDEMIP_RA_VALID_DEFAULT_S};
    for (embed_word i = 0u; i < 3u; i++)
    {
        g_cfg.valid_max_s = limit[i];
        args.hold_s = (i == 0u) ? 100u : 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, RAND_MAX32));
        expect_lifetimes(16000u, 0u, 0u);
        (void)at_time(Ra.tick, (held[i] * 1000u) - 1u, 0u);
        TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->items);
        (void)at_time(Ra.tick, held[i] * 1000u, 0u);
        TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->items);
    }
}

// A renewal of the same prefix is no news, so it does not bring the message forward. A change of its flags does.
void test_a_new_lifetime_alone_does_not_hurry_a_message(void)
{
    RaItemArgs args = {.prefix = g_pfx[0], .valid_s = 1000u, .kind = IDEMIP_RA_PREFIX, .len = 64u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, 0u, RAND_MAX32));
    embed_u32 now = 0u;
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        now = (embed_u32)next_at();
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now, RAND_MAX32));
    }
    const embed_u64 due = next_at();
    args.valid_s = 2000u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, now));
    TEST_ASSERT_EQUAL_UINT64(due, next_at());
    args.on_link = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, now));
    TEST_ASSERT_EQUAL_UINT64(now + 16000u, next_at());
}

// --- the check, RFC 4861 sec 6.2.7 ------------------------------------------------------

static void expect_conflict(embed_u8 conflict)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.check, g_peer, 100000u, 0u));
    TEST_ASSERT_EQUAL_HEX8(conflict, IO(work_a)->conflict);
}

// RFC 4861 sec 6.2.7: "Cur Hop Limit values (except for the unspecified value of zero other inconsistencies SHOULD be
// logged to system network management)."
void test_a_check_finds_each_field_that_conflicts(void)
{
    g_cfg.cur_hop = 64u;
    g_cfg.reachable_ms = 30000u;
    g_cfg.retrans_ms = 1000u;
    g_cfg.mtu = 1500u;
    g_cfg.preference = IDEMIP_ICMP6_PRF_HIGH;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
    embed_u8 *const mtu = msg_opt(IDEMIP_ICMP6_ND_OPT_MTU, 1u);
    (void)msg_opt(IDEMIP_ICMP6_ND_OPT_MTU, 2u);
    (void)msg_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 1u);
    (void)msg_opt(IDEMIP_NAT64_OPT_TYPE, 1u);
    expect_conflict(0u);
    g_msg[4] = 64u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 8, .val = 30000u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 12, .val = 1000u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = mtu + 4, .val = 1500u, .width = MMGR_ENDIAN_32);
    expect_conflict(0u);
    g_msg[4] = 32u;
    expect_conflict(IDEMIP_RA_CONFLICT_HOP);
    g_msg[5] = 0x40u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 8, .val = 30001u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 12, .val = 1001u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = mtu + 4, .val = 1492u, .width = MMGR_ENDIAN_32);
    expect_conflict(IDEMIP_RA_CONFLICT_HOP | IDEMIP_RA_CONFLICT_FLAGS | IDEMIP_RA_CONFLICT_REACHABLE |
                    IDEMIP_RA_CONFLICT_RETRANS | IDEMIP_RA_CONFLICT_MTU);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, give(Ra.check, g_pfx[0], 0u, 0u),
                                  "a source that is not link-local passed");
    g_msg[0] = (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give(Ra.check, g_peer, 0u, 0u));
}

// The lifetimes of a prefix that both have are the same, with some skew for one that runs down in real time.
//
// RFC 4861 sec 6.2.7: "Due to link propagation delays and potentially poorly synchronized clocks between the routers
// such comparison SHOULD allow some time skew."
// RFC 4861 sec 6.2.7: "The logging of errors SHOULD be restricted to conflicting information that causes hosts to
// switch from one value to another with each received advertisement."
void test_a_check_compares_the_lifetimes_of_a_prefix(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 1000u, 500u, EMBED_FALSE, 0u));
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
    embed_u8 *const opt = msg_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 4u);
    opt[2] = 64u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + 16, .at = g_pfx[1], .size = 16u);
    expect_conflict(0u); // the set of prefixes can differ
    EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + 16, .at = g_pfx[0], .size = 16u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 4, .val = 1000u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 8, .val = 500u, .width = MMGR_ENDIAN_32);
    expect_conflict(0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 8, .val = 499u, .width = MMGR_ENDIAN_32);
    expect_conflict(IDEMIP_RA_CONFLICT_PREFIX);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 4, .val = 1001u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 8, .val = 500u, .width = MMGR_ENDIAN_32);
    expect_conflict(IDEMIP_RA_CONFLICT_PREFIX);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 1000u, 500u, EMBED_TRUE, 0u));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 4, .val = 960u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 8, .val = 340u, .width = MMGR_ENDIAN_32);
    expect_conflict(0u); // 900 and 400 are left
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 4, .val = 961u, .width = MMGR_ENDIAN_32);
    expect_conflict(IDEMIP_RA_CONFLICT_PREFIX);
}

// RFC 8781 sec 5.2, for a router that has a NAT64 prefix.
//
// RFC 8781 sec 5.2: "Routers SHOULD inspect valid PREF64 options received on a given link and verify the consistency."
// RFC 8781 sec 5.2: "Routers SHOULD check and compare the following information"
void test_a_check_compares_the_nat64_prefixes(void)
{
    RaItemArgs args = {.prefix = g_pfx[0], .valid_s = 800u, .kind = IDEMIP_RA_NAT64, .len = 96u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 1000u, 500u, EMBED_FALSE, 0u));
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
    embed_u8 *const opt = msg_opt(IDEMIP_NAT64_OPT_TYPE, 2u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 2, .val = 800u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + 4, .at = g_pfx[1], .size = 12u);
    expect_conflict(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, 0u));
    expect_conflict(IDEMIP_RA_CONFLICT_NAT64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 2, .val = 0u, .width = MMGR_ENDIAN_16);
    expect_conflict(0u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + 4, .at = g_pfx[0], .size = 12u);
    expect_conflict(IDEMIP_RA_CONFLICT_NAT64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 2, .val = 800u, .width = MMGR_ENDIAN_16);
    expect_conflict(0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 2, .val = 800u | 6u, .width = MMGR_ENDIAN_16);
    expect_conflict(0u); // a code that names no length
    // A stale one of our own is not in the set.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 2, .val = 800u, .width = MMGR_ENDIAN_16);
    args.valid_s = 0u;
    args.hold_s = 1000u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, 0u));
    args.valid_s = 800u;
    args.prefix = g_pfx[1];
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, 0u));
    expect_conflict(IDEMIP_RA_CONFLICT_NAT64);
}

// RFC 9762 sec 6: "Routers SHOULD set the P flag to zero by default", and "Routers MUST allow the P flag to be
// configured separately from the A flag". sec 5 puts it at 0x10, after the L, A and R flags.
//
// RFC 9762 sec 6: "and SHOULD allow the operator to set the P flag value for any given prefix advertised in a PIO."
// RFC 9762 sec 6: "enabling or disabling the P flag MUST NOT trigger automatic changes in the A flag value set by the
// router."
void test_rfc9762_the_p_flag_is_separate_from_the_a_flag(void)
{
    const embed_u8 p_flag = IDEMIP_ENABLE_PD_PREFERRED ? IDEMIP_ICMP6_ND_PREFIX_FLAG_P : 0u;
    for (int mask = 0; mask < 4; mask++)
    {
        const embed_bool autonomous = (embed_bool)((mask & 1) != 0);
        const embed_bool preferred = (embed_bool)((mask & 2) != 0);
        const RaItemArgs args = {.prefix = g_pfx[0],
                                 .valid_s = 7200u,
                                 .preferred_s = 3600u,
                                 .kind = IDEMIP_RA_PREFIX,
                                 .len = 64u,
                                 .on_link = EMBED_TRUE,
                                 .autonomous = autonomous,
                                 .pd_preferred = preferred};
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, item(&args, 0u));
        to_due(0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
        const embed_u8 *const opt = out_opt(IDEMIP_ICMP6_ND_OPT_PREFIX, 0u);
        TEST_ASSERT_NOT_NULL(opt);
        TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_ND_PREFIX_FLAG_L | (autonomous ? IDEMIP_ICMP6_ND_PREFIX_FLAG_A : 0u) |
                                   (preferred ? p_flag : 0u),
                               opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS]);
    }
}

// --- the unicast answers of RFC 7772 sec 5.1 -----------------------------------------

#if IDEMIP_ENABLE_RA_UNICAST
// A solicitation of host number @p host, with its link-layer address.
static IdemIpStatus solicit_of(embed_u8 host, embed_u32 now_ms, embed_u32 rand)
{
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u};
    addr[15] = host;
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN);
    (void)msg_opt(IDEMIP_ICMP6_ND_OPT_NONCE, 1u);
    (void)msg_opt(IDEMIP_ICMP6_ND_OPT_SLLA, 1u);
    return give(Ra.solicit, addr, now_ms, rand);
}

// The message of a tick at @p now_ms goes to host number @p host, or to the all-nodes group for 0.
static void expect_answer(embed_u8 host, embed_u32 now_ms)
{
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u};
    dst[15] = host;
    if (host == 0u)
    {
        dst[0] = 0xFFu;
        dst[1] = 0x02u;
        dst[15] = 1u;
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, now_ms, RAND_MAX32));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(dst, IO(work_a)->dst, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_HEX16_MESSAGE(0u, icmp6_build.cksum_compute(g_out, IO(work_a)->len, g_src, dst),
                                    "the Checksum does not hold");
}

static void unicast_from(embed_u32 now_ms)
{
    g_cfg.answer_unicast = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind(&g_cfg));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.start, now_ms, RAND_MAX32));
}
#endif

// RFC 7772 sec 5.1: the router responds "with unicast Router Advertisements". RFC 4861 sec 6.2.6 has the random delay
// "in all cases", and resets the interval timer for the answer to the group alone.
void test_rfc7772_a_host_has_its_own_answer(void)
{
#if IDEMIP_ENABLE_RA_UNICAST
    unicast_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(7u, 1000u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64(1500u, next_at());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(7u, 1100u, 0u));
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(1500u, next_at(), "a second solicitation moved the answer");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 1499u, 0u));
    expect_answer(7u, 1500u);
    TEST_ASSERT_EQUAL_UINT16(1800u, icmp6_nd.ra_lifetime(g_out));
    TEST_ASSERT_FALSE(IO(work_a)->owed);
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(16000u, next_at(), "a unicast answer moved the interval timer");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 15999u, 0u));
    expect_answer(0u, 16000u);
#else
    TEST_IGNORE_MESSAGE("this build has no unicast answers");
#endif
}

// The conditions of RFC 7772 sec 5.1: "The Router Solicitation's source address is not the unspecified address", and
// "The solicitation contains a valid Source Link-Layer Address option." An option of 16 octets is not the one of
// Ethernet.
void test_rfc7772_the_other_solicitations_have_the_usual_answer(void)
{
#if IDEMIP_ENABLE_RA_UNICAST
    for (embed_u32 i = 0u; i < 4u; i++)
    {
        unicast_from(0u);
        msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN);
        if (i >= 2u)
        {
            (void)msg_opt(IDEMIP_ICMP6_ND_OPT_SLLA, (i == 2u) ? 2u : 1u);
        }
        g_cfg.answer_unicast = (embed_bool)(i != 3u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, (i == 0u) ? g_none : g_peer, 1000u, 0u));
        expect_answer(0u, 1000u);
    }
#else
    TEST_IGNORE_MESSAGE("this build has no unicast answers");
#endif
}

// RFC 4861 sec 6.2.6 has the limit of one message each 3 seconds for the all-nodes group alone.
void test_rfc7772_a_unicast_answer_is_not_a_multicast_for_the_limit(void)
{
#if IDEMIP_ENABLE_RA_UNICAST
    unicast_from(0u);
    expect_answer(0u, 16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(7u, 16100u, 0u));
    expect_answer(7u, 16100u);
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_none, 16200u, 0u));
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(19000u, next_at(), "the limit runs from the last multicast");
    // With no multicast before it, a unicast answer puts no limit on the first one.
    unicast_from(100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(7u, 200u, 0u));
    expect_answer(7u, 200u);
    msg_begin((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give(Ra.solicit, g_none, 300u, 0u));
    TEST_ASSERT_EQUAL_UINT64(300u, next_at());
#else
    TEST_IGNORE_MESSAGE("this build has no unicast answers");
#endif
}

// RFC 4861 sec 6.2.6: a delay that ends later than the next multicast is ignored, and that message is the answer. It is
// also the answer of each host that waits.
void test_rfc7772_a_multicast_answers_each_host_that_waits(void)
{
#if IDEMIP_ENABLE_RA_UNICAST
    unicast_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(7u, 15600u, RAND_MAX32));
    TEST_ASSERT_EQUAL_UINT64(16000u, next_at());
    expect_answer(0u, 16000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 17000u, 0u));

    // One host more than the slots has the usual answer, which leaves none of the others to answer.
    unicast_from(0u);
    for (embed_u32 host = 1u; host <= IDEMIP_RA_ANSWERS; host++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of((embed_u8)host, 1000u, RAND_MAX32));
    }
    TEST_ASSERT_EQUAL_UINT64(1500u, next_at());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of((embed_u8)(IDEMIP_RA_ANSWERS + 1u), 1000u, 0u));
    TEST_ASSERT_EQUAL_UINT64(1000u, next_at());
    expect_answer(0u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 1500u, 0u));
#else
    TEST_IGNORE_MESSAGE("this build has no unicast answers");
#endif
}

// Each host has its own deadline. One tick gives one message, and the next one gives the other.
void test_rfc7772_each_host_has_its_own_time(void)
{
#if IDEMIP_ENABLE_RA_UNICAST && IDEMIP_RA_ANSWERS > 1u
    unicast_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(7u, 1000u, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(8u, 1100u, 0u));
    TEST_ASSERT_EQUAL_UINT64(1100u, next_at());
    expect_answer(8u, 1100u);
    TEST_ASSERT_EQUAL_UINT64(1500u, next_at());
    TEST_ASSERT_EQUAL_UINT32(400u, wait_at(1100u));
    // The slot of a host that has its answer is free again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(8u, 1200u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 1500u, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 1500u, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 1500u, RAND_MAX32));
#else
    TEST_IGNORE_MESSAGE("this build has one unicast answer at most");
#endif
}

// The slot of a host is free when its message is whole, so as many hosts as there are slots can wait again.
void test_rfc7772_an_answer_that_went_out_leaves_its_slot(void)
{
#if IDEMIP_ENABLE_RA_UNICAST
    unicast_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(100u, 1000u, 0u));
    expect_answer(100u, 1000u);
    for (embed_u32 host = 1u; host <= IDEMIP_RA_ANSWERS; host++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of((embed_u8)host, 1000u + host, RAND_MAX32));
    }
    for (embed_u32 host = 1u; host <= IDEMIP_RA_ANSWERS; host++)
    {
        expect_answer((embed_u8)host, 1500u + host);
    }
#else
    TEST_IGNORE_MESSAGE("this build has no unicast answers");
#endif
}

// RFC 4861 sec 6.2.3 lets one advertisement go out in parts, and each part goes to the host.
void test_rfc7772_each_part_of_an_answer_goes_to_the_host(void)
{
#if IDEMIP_ENABLE_RA_UNICAST
    unicast_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[0], 7200u, 3600u, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, prefix_item(g_pfx[1], 7200u, 3600u, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(2u, 1000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.tick, 1000u, RAND_MAX32));
    embed_u32 parts = 0u;
    do
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, build_cap(64u));
        TEST_ASSERT_EQUAL_HEX16(0u, icmp6_build.cksum_compute(g_out, IO(work_a)->len, g_src, g_peer));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer, IO(work_a)->dst, IDEMIP_IP6_ADDR_LEN);
        parts++;
    } while (IO(work_a)->owed);
    TEST_ASSERT_EQUAL_UINT32(2u, parts);
#else
    TEST_IGNORE_MESSAGE("this build has no unicast answers");
#endif
}

// RFC 4861 sec 6.2.5: the final messages are multicast. A host with a unicast answer alone knows the router, so they go
// out, and no host that waits has an answer from a router that stops.
void test_rfc7772_a_router_that_stops_tells_a_host_with_a_unicast_answer(void)
{
#if IDEMIP_ENABLE_RA_UNICAST
    unicast_from(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(7u, 1000u, 0u));
    expect_answer(7u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, solicit_of(8u, 1100u, RAND_MAX32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, at_time(Ra.stop, 1200u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_RA_CEASING, IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT64(1200u, next_at());
    expect_answer(0u, 1200u);
    TEST_ASSERT_EQUAL_UINT16(0u, icmp6_nd.ra_lifetime(g_out));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, at_time(Ra.tick, 1700u, 0u));
#else
    TEST_IGNORE_MESSAGE("this build has no unicast answers");
#endif
}
