// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for nat64: the borrow, the PREF64 option of RFC 8781, the discovery of RFC 7050 sec 3, and the address
// format of RFC 6052, whose Table 1 and Table 2 give the known answers.

#include "src/nd/nat64.h"

#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_NAT64_BORROW + 16))
#define IO(w) IDEMIP_NAT64_IO(w)
#define IP4_DOC 0xC0000221u    // 192.0.2.33, the address of RFC 6052 Table 1
#define IP4_GLOBAL 0x08080808u // an address in no block of RFC 5735

static embed_u8 *work_a;
static embed_u8 *work_b;
static embed_u8 g_opt[IDEMIP_NAT64_OPT_BYTES];

// 2001:db8:122:344::, the longest prefix of RFC 6052 Table 1.
static const embed_u8 g_prefix[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0x03, 0x44};
static const embed_u8 g_wkp[IDEMIP_IP6_ADDR_LEN] = {0x00, 0x64, 0xFF, 0x9B};

static void arm(embed_u8 *w)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = IDEMIP_NAT64_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_NAT64_BORROW, .val = CANARY, .bytes = 16u);
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_BYTES, idemip_owner_nat64);
    idemip_test_borrow(&work_b, WORK_BYTES, idemip_owner_nat64);
    arm(work_a);
    arm(work_b);
    Nat64.clear(work_a);
    Nat64.clear(work_b);
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_NAT64_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work_a[i], "a write landed past IDEMIP_NAT64_BORROW");
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work_b[i], "a write landed past IDEMIP_NAT64_BORROW");
    }
}

// One option of RFC 8781 sec 4 Figure 1. The lifetime is a multiple of 8 seconds.
static void option_in(embed_u8 *w, const embed_u8 *prefix, embed_u8 code, embed_u32 lifetime_s, embed_u32 now_ms)
{
    g_opt[0] = IDEMIP_NAT64_OPT_TYPE;
    g_opt[1] = IDEMIP_NAT64_OPT_LEN;
    g_opt[2] = (embed_u8)(lifetime_s >> 8);
    g_opt[3] = (embed_u8)(lifetime_s | code);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_opt + IDEMIP_NAT64_OPT_OFF_PREFIX, .at = prefix,
               .size = IDEMIP_NAT64_PREFIX_BYTES);
    IO(w)->option_args.option = g_opt;
    IO(w)->option_args.len = EMBED_SIZEOF(g_opt);
    IO(w)->option_args.now_ms = now_ms;
    Nat64.option_in(w);
}

static void aaaa_in(embed_u8 *w, const embed_u8 *addr, embed_u32 ttl_s, embed_u32 now_ms)
{
    IO(w)->aaaa_args.addr = addr;
    IO(w)->aaaa_args.ttl_s = ttl_s;
    IO(w)->aaaa_args.now_ms = now_ms;
    Nat64.aaaa_in(w);
}

static void synth(embed_u8 *w, embed_u8 index, embed_u32 ip4)
{
    IO(w)->map_args.index = index;
    IO(w)->map_args.ip4 = ip4;
    Nat64.synth(w);
}

static void extract(embed_u8 *w, const embed_u8 *addr)
{
    IO(w)->map_args.addr = addr;
    Nat64.extract(w);
}

static void tick_at(embed_u8 *w, embed_u32 now_ms)
{
    IO(w)->tick_args.now_ms = now_ms;
    Nat64.tick(w);
}

// The status of the call before, whether it discarded its operand, and how many prefixes the list has.
static void expect(const embed_u8 *w, IdemIpStatus status, embed_bool ignored, embed_u8 prefixes)
{
    const Nat64Io *const io = (const Nat64Io *)(const void *)w;
    TEST_ASSERT_EQUAL_INT(status, io->status);
    TEST_ASSERT_EQUAL_INT(ignored, io->ignored);
    TEST_ASSERT_EQUAL_UINT8(prefixes, io->prefixes);
}

// --- the borrow --------------------------------------------------------------

static void call_every_entry(embed_u8 *w)
{
    Nat64.option_in(w);
    Nat64.aaaa_in(w);
    Nat64.get(w);
    Nat64.synth(w);
    Nat64.extract(w);
    Nat64.tick(w);
}

void test_every_entry_survives_a_null_borrow(void)
{
    Nat64.clear(EMBED_NULL);
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

void test_an_uncleared_borrow_is_refused(void)
{
    void (*const entries[])(embed_u8 *) = {Nat64.option_in, Nat64.aaaa_in, Nat64.get,
                                           Nat64.synth,     Nat64.extract, Nat64.tick};
    arm(work_a);
    for (embed_word i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        IO(work_a)->status = IDEMIP_OK;
        entries[i](work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    }
}

void test_the_map_is_ordered_aligned_and_in_the_borrow(void)
{
    TEST_ASSERT_TRUE((embed_word)IDEMIP_NAT64_OFF_CTX >= EMBED_SIZEOF(Nat64Io));
    TEST_ASSERT_TRUE((embed_word)IDEMIP_NAT64_OFF_ENTRIES > (embed_word)IDEMIP_NAT64_OFF_CTX);
    TEST_ASSERT_TRUE((embed_word)IDEMIP_NAT64_OFF_END <= (embed_word)IDEMIP_NAT64_BORROW);
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_NAT64_OFF_CTX & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_NAT64_OFF_ENTRIES & (IDEMIP_ALIGN - 1u));
}

// RFC 8781 sec 5.1: "The host SHOULD treat the PREF64 as being specific to the network interface it was received on."
void test_two_borrows_share_no_prefix(void)
{
    option_in(work_a, g_prefix, 0u, 800u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    synth(work_b, 0u, IP4_GLOBAL);
    expect(work_b, IDEMIP_ERR, EMBED_FALSE, 0u);
    Nat64.clear(work_a);
    synth(work_a, 0u, IP4_GLOBAL);
    expect(work_a, IDEMIP_ERR, EMBED_FALSE, 0u);
}

void test_a_null_operand_is_refused(void)
{
    Nat64.option_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->option_args.option = g_opt;
    IO(work_a)->option_args.len = 1u;
    Nat64.option_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    aaaa_in(work_a, EMBED_NULL, 100u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    extract(work_a, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- RFC 6052 ----------------------------------------------------------------

// Table 1: one IPv4 address behind a prefix of each length. The codes are those of RFC 8781 sec 4, so the option gives
// the prefix, the synth gives the address, and the extract gives the IPv4 address back.
//
// RFC 6052 sec 2.2: "These bits MUST be set to zero."
// RFC 6052 sec 2.2: "the 4 octets of the address may be separated by the reserved octet "u", whose 8 bits MUST be set
// to zero."
// RFC 6052 sec 3.3: "IPv4-translatable and IPv4-converted IPv6 addresses MUST be constructed as specified in Section
// 2.2."
void test_each_prefix_length_gives_the_address_of_rfc_6052_table_1(void)
{
    static const embed_u8 prefix[6][IDEMIP_IP6_ADDR_LEN] = {{0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0x03, 0x44},
                                                            {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0x03, 0x44},
                                                            {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0x03},
                                                            {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22},
                                                            {0x20, 0x01, 0x0D, 0xB8, 0x01},
                                                            {0x20, 0x01, 0x0D, 0xB8}};
    static const embed_u8 len[6] = {96u, 64u, 56u, 48u, 40u, 32u};
    static const embed_u8 want[6][IDEMIP_IP6_ADDR_LEN] = {
        {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0x03, 0x44, 0, 0, 0, 0, 0xC0, 0x00, 0x02, 0x21},
        {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0x03, 0x44, 0, 0xC0, 0x00, 0x02, 0x21},
        {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0x03, 0xC0, 0, 0x00, 0x02, 0x21},
        {0x20, 0x01, 0x0D, 0xB8, 0x01, 0x22, 0xC0, 0x00, 0, 0x02, 0x21},
        {0x20, 0x01, 0x0D, 0xB8, 0x01, 0xC0, 0x00, 0x02, 0, 0x21},
        {0x20, 0x01, 0x0D, 0xB8, 0xC0, 0x00, 0x02, 0x21}};
    for (embed_u8 code = 0u; code < 6u; code++)
    {
        Nat64.clear(work_a);
        option_in(work_a, prefix[code], code, 800u, 0u);
        expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
        TEST_ASSERT_EQUAL_UINT8(len[code], IO(work_a)->len);
        synth(work_a, 0u, IP4_DOC);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want[code], IO(work_a)->addr, IDEMIP_IP6_ADDR_LEN);
        extract(work_a, want[code]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_HEX32(IP4_DOC, IO(work_a)->ip4);
    }
}

// Sec 3.1: "The Well-Known Prefix MUST NOT be used to represent non-global IPv4 addresses". A prefix of the network
// can.
void test_the_well_known_prefix_takes_global_addresses_alone(void)
{
    static const embed_u32 local[] = {0x00000001u, 0x0A010203u, 0x647FFFFFu, 0x7F000001u, 0xA9FE0101u,
                                      0xAC1FFFFFu, 0xC0000008u, 0xC0000221u, 0xC0586301u, 0xC0A80001u,
                                      0xC613FFFFu, 0xC6336401u, 0xCB007101u, 0xE0000001u, 0xFFFFFFFFu};
    static const embed_u32 global[] = {IP4_GLOBAL, 0x64800000u, 0xAC200000u, 0xC0000100u, 0xC6140000u, 0xDFFFFFFFu};
    static const embed_u8 refused[IDEMIP_IP6_ADDR_LEN] = {0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0, 10, 1, 2, 3};
    option_in(work_a, g_wkp, 0u, 800u, 0u);
    option_in(work_b, g_prefix, 0u, 800u, 0u);
    for (embed_word i = 0u; i < EMBED_SIZEOF(local) / EMBED_SIZEOF(local[0]); i++)
    {
        synth(work_a, 0u, local[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
        synth(work_b, 0u, local[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_b)->status);
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(global) / EMBED_SIZEOF(global[0]); i++)
    {
        synth(work_a, 0u, global[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    extract(work_a, refused);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// Sec 2.2: the bits of the suffix "are reserved for future extensions". A bit there changes nothing for the receiver,
// for each prefix that leaves a suffix.
//
// RFC 6052 sec 2.2: "These bits are reserved for future extensions and SHOULD be set to zero."
// RFC 6052 sec 2.2: "SHOULD ignore the bits' value and proceed as if the bits' value were zero."
void test_the_bits_of_a_suffix_are_ignored(void)
{
    static const embed_u8 prefix[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8};
    static const embed_u8 first[] = {13u, 12u, 11u, 10u, 9u}; // of the suffix, for the codes 1 to 5
    for (embed_u8 i = 0u; i < EMBED_SIZEOF(first); i++)
    {
        embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
        Nat64.clear(work_a);
        // Explicit cast narrows the code, 5 at most.
        option_in(work_a, prefix, (embed_u8)(i + 1u), 800u, 0u);
        synth(work_a, 0u, IP4_DOC);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = addr, .at = IO(work_a)->addr, .size = EMBED_SIZEOF(addr));
        for (embed_u8 at = first[i]; at < IDEMIP_IP6_ADDR_LEN; at++)
        {
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, addr[at], "the suffix of an address that goes out is not zero");
            addr[at] = 0xFFu;
        }
        extract(work_a, addr);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_HEX32(IP4_DOC, IO(work_a)->ip4);
    }
}

// An address of another prefix and one with a bit in the octet "u" are not synthetic. Of two prefixes that an address
// has, the longer one is its own.
//
// RFC 7050 sec 3: "a node SHOULD use all of them when determining whether other received IPv6 addresses are synthetic."
// RFC 8781 sec 5: "SHOULD follow the recommendations given in Section 3 of [RFC7050], limited to the NAT64 prefixes
// that have a nonzero lifetime."
// RFC 8781 sec 5.1: "SHOULD follow the recommendations given in Section 3 of [RFC7050], limited to the NAT64 prefixes
// that have a nonzero lifetime."
void test_extract_takes_the_longest_prefix_that_the_address_has(void)
{
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    option_in(work_a, g_prefix, 5u, 800u, 0u);
    option_in(work_a, g_prefix, 0u, 800u, 0u);
    option_in(work_a, g_prefix, 1u, 800u, 0u);
    synth(work_a, 1u, IP4_DOC);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = addr, .at = IO(work_a)->addr, .size = EMBED_SIZEOF(addr));
    extract(work_a, addr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(96u, IO(work_a)->len);
    TEST_ASSERT_EQUAL_HEX32(IP4_DOC, IO(work_a)->ip4);
    addr[IDEMIP_NAT64_OFF_U] = 1u;
    extract(work_a, addr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    addr[IDEMIP_NAT64_OFF_U] = 0u;
    addr[0] = 0x30u;
    extract(work_a, addr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- RFC 8781 ----------------------------------------------------------------

// Sec 4: the receiver "MUST ignore the PREF64 option if the Length field value is not 2" and for a Prefix Length Code
// past
// 5. A prefix that makes no unicast address, and one with a bit in the octet "u", are not usable either.
//
// RFC 6052 sec 2.2: "When using a /96 Network-Specific Prefix, the administrators MUST ensure that the bits 64 to 71
// are set to zero."
// RFC 8781 sec 4: "The receiver MUST ignore the PREF64 option if the Prefix Length Code field is not set to one of
// those values."
void test_an_unusable_option_is_ignored(void)
{
    static const embed_u8 none[IDEMIP_IP6_ADDR_LEN] = {0};
    static const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02};
    static const embed_u8 marked[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 1};
    const embed_u8 *const bad[] = {none, group, marked};
    for (embed_word i = 0u; i < 3u; i++)
    {
        option_in(work_a, bad[i], 0u, 800u, 0u);
        expect(work_a, IDEMIP_OK, EMBED_TRUE, 0u);
    }
    option_in(work_a, g_prefix, 6u, 800u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_TRUE, 0u);
    option_in(work_b, g_prefix, 0u, 0u, 0u);
    IO(work_b)->option_args.len = IDEMIP_NAT64_OPT_BYTES - 1u;
    Nat64.option_in(work_b);
    expect(work_b, IDEMIP_OK, EMBED_TRUE, 0u);
    IO(work_b)->option_args.len = IDEMIP_NAT64_OPT_BYTES;
    g_opt[1] = 3u;
    Nat64.option_in(work_b);
    expect(work_b, IDEMIP_OK, EMBED_TRUE, 0u);
    g_opt[1] = IDEMIP_NAT64_OPT_LEN;
    g_opt[0] = 25u;
    Nat64.option_in(work_b);
    expect(work_b, IDEMIP_OK, EMBED_TRUE, 0u);
}

// Sec 4.1: the lifetime is in units of 8 seconds, 65528 seconds at most. A second option starts it again, and one with
// a lifetime of 0 takes the prefix out.
//
// RFC 8781 sec 4.1: "The receiver MUST multiply the Scaled Lifetime value by 8"
// RFC 8781 sec 4.1: "A lifetime of 0 indicates that the prefix SHOULD NOT be used anymore."
void test_the_lifetime_of_a_prefix_runs_and_ends(void)
{
    option_in(work_a, g_prefix, 0u, 65528u, 0u);
    TEST_ASSERT_EQUAL_UINT64(
        65528000u, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &IO(work_a)->expire_at));
    option_in(work_a, g_prefix, 0u, 8u, 1000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    tick_at(work_a, 8999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    tick_at(work_a, 9000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->expired);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->refresh, "the prefix of a router asked for a query");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_prefix, IO(work_a)->prefix, IDEMIP_IP6_ADDR_LEN);

    option_in(work_a, g_prefix, 0u, 800u, 9000u);
    option_in(work_a, g_prefix, 0u, 0u, 9000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 0u);
    option_in(work_a, g_prefix, 0u, 0u, 9000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 0u);
}

// The list keeps the order in which the prefixes came. A full one gives up the prefix that expires first.
void test_a_full_list_gives_up_the_prefix_that_expires_first(void)
{
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8};
    for (embed_u8 i = 0u; i < IDEMIP_NAT64_PREFIXES; i++)
    {
        prefix[7] = i;
        option_in(work_a, prefix, 0u, (i == 1u) ? 80u : 800u, 0u);
        TEST_ASSERT_EQUAL_UINT8(i, IO(work_a)->entry);
    }
    prefix[7] = 0xEEu;
    option_in(work_a, prefix, 0u, 800u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, IDEMIP_NAT64_PREFIXES);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_NAT64_PREFIXES - 1u, IO(work_a)->entry);
    IO(work_a)->map_args.index = 1u;
    Nat64.get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8(2u, IO(work_a)->prefix[7]);
    IO(work_a)->map_args.index = IDEMIP_NAT64_PREFIXES;
    Nat64.get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- RFC 7050 ----------------------------------------------------------------

// Sec 3: "the node SHALL determine the used address format by searching the received IPv6 addresses for the WKN's
// well-known IPv4 addresses." Each length, with each of the two.
//
// RFC 7050 sec 3: "the node SHALL determine the used address format by searching the received IPv6 addresses for the
// WKN's well-known IPv4 addresses."
// RFC 7050 sec 3: "The node SHALL assume the well-known IPv4 addresses might be found at the locations specified by
// [RFC6052],"
void test_a_record_gives_a_prefix_of_each_length(void)
{
    static const embed_u8 code_len[6] = {96u, 64u, 56u, 48u, 40u, 32u};
    for (embed_u8 i = 0u; i < 12u; i++)
    {
        embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
        const embed_u8 code = (embed_u8)(i >> 1);
        option_in(work_a, g_prefix, code, 800u, 0u);
        synth(work_a, 0u, ((i & 1u) != 0u) ? IDEMIP_NAT64_WKA_SECOND : IDEMIP_NAT64_WKA_FIRST);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = addr, .at = IO(work_a)->addr, .size = EMBED_SIZEOF(addr));
        Nat64.clear(work_a);
        Nat64.clear(work_b);
        aaaa_in(work_b, addr, 100u, 0u);
        expect(work_b, IDEMIP_OK, EMBED_FALSE, 1u);
        TEST_ASSERT_TRUE(IO(work_b)->from_dns);
        TEST_ASSERT_EQUAL_UINT8(code_len[code], IO(work_b)->len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_prefix, IO(work_b)->prefix, 4u);
    }
}

// Sec 3: a value that "is present only once in an IPv6 address" marks the prefix. With the first address there twice,
// "the node SHALL repeat the search with the other well-known IPv4 address."
void test_a_well_known_address_that_is_there_twice_does_not_mark_the_prefix(void)
{
    // 192.0.0.170 is at the octets 2 and 12 of the first. The second has it at 2, and 192.0.0.171 at 12.
    static const embed_u8 twice[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0xC0, 0, 0,    0xAA, 0, 0,
                                                        0,    0,    0,    0, 0xC0, 0,    0, 0xAA};
    static const embed_u8 other[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0xC0, 0, 0,    0xAA, 0, 0,
                                                        0,    0,    0,    0, 0xC0, 0,    0, 0xAB};
    static const embed_u8 both[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0xC0, 0, 0, 0xAA,
                                                       0,    0,    0,    0,    0xC0, 0, 0, 0xAA};
    static const embed_u8 none[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1};
    static const embed_u8 marked[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0,    0, 0, 0,
                                                         1,    0,    0,    0,    0xC0, 0, 0, 0xAA};
    static const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0xAA};
    const embed_u8 *const bad[] = {twice, both, none, marked, group};
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        aaaa_in(work_a, bad[i], 100u, 0u);
        expect(work_a, IDEMIP_OK, EMBED_TRUE, 0u);
    }
    aaaa_in(work_a, other, 100u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    TEST_ASSERT_EQUAL_UINT8(96u, IO(work_a)->len);
}

static const embed_u8 g_record[IDEMIP_IP6_ADDR_LEN] = {0x00, 0x64, 0xFF, 0x9B, 0,    0, 0, 0,
                                                       0,    0,    0,    0,    0xC0, 0, 0, 0xAA};

// Sec 3: a node "SHOULD repeat the discovery process ten seconds before the TTL of the Well-Known Name's synthetic AAAA
// resource record expires." The call reports it once, and once more when the prefix goes with no new answer.
void test_a_record_asks_for_a_new_query_before_it_expires(void)
{
    aaaa_in(work_a, g_record, 60u, 0u);
    tick_at(work_a, 49999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    tick_at(work_a, 50000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    TEST_ASSERT_TRUE(IO(work_a)->refresh);
    TEST_ASSERT_FALSE(IO(work_a)->expired);
    tick_at(work_a, 50001u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    tick_at(work_a, 60000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 0u);
    TEST_ASSERT_TRUE(IO(work_a)->refresh);
    TEST_ASSERT_TRUE(IO(work_a)->expired);

    // A TTL of ten seconds has no time before those ten, so its query comes at its end.
    aaaa_in(work_a, g_record, 10u, 60000u);
    tick_at(work_a, 69999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    tick_at(work_a, 70000u);
    TEST_ASSERT_TRUE(IO(work_a)->refresh);
    TEST_ASSERT_TRUE(IO(work_a)->expired);
    aaaa_in(work_a, g_record, 60u, 70000u);
    aaaa_in(work_a, g_record, 0u, 70000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 0u);
}

// RFC 2181 sec 5.4 has a new answer take the place of the old one. With its last record, each prefix that the answer
// does not have leaves the list, and one record with no use in it does not change that.
void test_the_last_record_of_an_answer_ends_the_answer_before_it(void)
{
    static const embed_u8 other[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u,       0x0Du, 0xB8u, 0u,
                                                        0x77u, [12] = 192u, 0u,    0u,    171u};
    static const embed_u8 useless[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 1u};
    aaaa_in(work_a, g_record, 60u, 0u);
    aaaa_in(work_a, other, 60u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 2u);
    IO(work_a)->aaaa_args.last = EMBED_TRUE;
    aaaa_in(work_a, other, 60u, 1000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    TEST_ASSERT_TRUE(IO(work_a)->changed);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(other, IO(work_a)->prefix, 12u);
    aaaa_in(work_a, other, 60u, 2000u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    TEST_ASSERT_FALSE(IO(work_a)->changed);

    IO(work_a)->aaaa_args.last = EMBED_FALSE;
    aaaa_in(work_a, g_record, 60u, 3000u);
    IO(work_a)->aaaa_args.last = EMBED_TRUE;
    aaaa_in(work_a, useless, 60u, 3000u);
    expect(work_a, IDEMIP_OK, EMBED_TRUE, 1u);
    TEST_ASSERT_TRUE(IO(work_a)->changed);

    option_in(work_a, g_prefix, 0u, 800u, 3000u);
    aaaa_in(work_a, other, 60u, 4000u);
    expect(work_a, IDEMIP_OK, EMBED_TRUE, 1u);
}

// RFC 8781 sec 5.1: hosts "SHOULD select one source of information only", and the option comes before the name.
//
// RFC 8781 sec 5.1: "The RECOMMENDED order is"
void test_the_prefix_of_a_router_comes_before_that_of_a_record(void)
{
    aaaa_in(work_a, g_record, 60u, 0u);
    option_in(work_a, g_wkp, 0u, 0u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    option_in(work_a, g_prefix, 0u, 800u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
    TEST_ASSERT_FALSE(IO(work_a)->from_dns);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_prefix, IO(work_a)->prefix, IDEMIP_IP6_ADDR_LEN);
    aaaa_in(work_a, g_record, 60u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_TRUE, 1u);
    option_in(work_a, g_prefix, 0u, 0u, 0u);
    aaaa_in(work_a, g_record, 60u, 0u);
    expect(work_a, IDEMIP_OK, EMBED_FALSE, 1u);
}

// --- the wait ----------------------------------------------------------------

static embed_u32 wait_at(embed_u32 now_ms)
{
    IO(work_a)->tick_args.now_ms = now_ms;
    Nat64.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    return IO(work_a)->until_ms;
}

// The wait ends when the lifetime of a prefix does. For the prefix of an AAAA record it ends before that, at the time
// of the next query (RFC 7050 sec 3).
void test_the_wait_ends_with_a_prefix(void)
{
    static const embed_u8 record[IDEMIP_IP6_ADDR_LEN] = {0x00, 0x64, 0xFF, 0x9B, [12] = 192u, [15] = 170u};
    static const embed_u32 ttl_s = IDEMIP_NAT64_REFRESH_S + 1000u;
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(1000u));
    aaaa_in(work_a, record, ttl_s, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(1000000u, wait_at(1000u));
    tick_at(work_a, 1000999u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "the tick had work before the wait ended");
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(1001000u));
    tick_at(work_a, 1001000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_NAT64_REFRESH_S * 1000u, wait_at(1001000u));
    option_in(work_a, g_wkp, 0u, 80u, 2000000u);
    TEST_ASSERT_EQUAL_UINT32(80000u, wait_at(2000000u));
    tick_at(work_a, 2080000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(2080000u));
    Nat64.wait(EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = IDEMIP_NAT64_BORROW);
    Nat64.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, IO(work_a)->until_ms);
}

// The caller hears of a list that changed, and of nothing where an option repeats what the list has.
void test_an_option_that_repeats_the_list_changes_nothing(void)
{
    option_in(work_a, g_wkp, 0u, 80u, 1000u);
    TEST_ASSERT_TRUE(IO(work_a)->changed);
    option_in(work_a, g_wkp, 0u, 800u, 2000u);
    TEST_ASSERT_FALSE(IO(work_a)->changed);
    option_in(work_a, g_prefix, 0u, 800u, 2000u);
    TEST_ASSERT_TRUE(IO(work_a)->changed);
    option_in(work_a, g_wkp, 0u, 0u, 3000u);
    TEST_ASSERT_TRUE(IO(work_a)->changed);
    option_in(work_a, g_wkp, 0u, 0u, 3000u);
    TEST_ASSERT_FALSE(IO(work_a)->changed);
}
