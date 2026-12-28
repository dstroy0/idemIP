// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The RFC 7217 sec 5 and RFC 8981 sec 3.3.2 identifier generator. Neither RFC prints a vector, so the
// pinned identifiers come from an independent SHA-256 (Python hashlib) over the block iid.c documents:
// the prefix cleared past its length, the length, Net_Iface and Network_ID each behind its length,
// Time for a temporary identifier, DAD_Counter and the key. Every other case asserts a property the
// RFC text states.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"
#include "src/nd/iid.h"

#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_IID_BORROW + 16))
static embed_u8 *work;

static const embed_u8 g_stable_key[IDEMIP_IID_SECRET_BYTES] = {0x10u, 0x11u, 0x12u, 0x13u, 0x14u, 0x15u, 0x16u, 0x17u,
                                                               0x18u, 0x19u, 0x1Au, 0x1Bu, 0x1Cu, 0x1Du, 0x1Eu, 0x1Fu};
static const embed_u8 g_temp_key[IDEMIP_IID_SECRET_BYTES] = {0x20u, 0x21u, 0x22u, 0x23u, 0x24u, 0x25u, 0x26u, 0x27u,
                                                             0x28u, 0x29u, 0x2Au, 0x2Bu, 0x2Cu, 0x2Du, 0x2Eu, 0x2Fu};
// 2001:db8:1:2::/64, with octets past the prefix that F() must not read.
static const embed_u8 g_prefix[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x00u, 0x01u, 0x00u, 0x02u,
                                      0xAAu, 0xAAu, 0xAAu, 0xAAu, 0xAAu, 0xAAu, 0xAAu, 0xAAu};
static const embed_u8 g_prefix_clean[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x00u, 0x01u, 0x00u, 0x02u};
static const embed_u8 g_other_prefix[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x00u, 0x01u, 0x00u, 0x03u};
static const embed_u8 g_mac[6] = {0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u};
static const embed_u8 g_other_mac[6] = {0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u};
static const embed_u8 g_ssid[3] = {'l', 'a', 'b'};

static void arm(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = WORK_BYTES);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IID_BORROW, .val = CANARY,
               .bytes = WORK_BYTES - IDEMIP_IID_BORROW);
}

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_iid);
    arm();
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_IID_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_IID_BORROW");
    }
}

static IidIo *io(void)
{
    return IDEMIP_IID_IO(work);
}

static void seed_ok(void)
{
    Iid.clear(work);
    io()->seed_args.stable_key = g_stable_key;
    io()->seed_args.temporary_key = g_temp_key;
    Iid.seed(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

// The parameters of the pinned vectors: 2001:db8:1:2::/64, the MAC as Net_Iface, no Network_ID.
static void aim(void)
{
    io()->gen_args = (IidGenArgs){.prefix = g_prefix,
                                  .net_iface = g_mac,
                                  .network_id = EMBED_NULL,
                                  .now_ms = 1000u,
                                  .prefix_len = 64u,
                                  .net_iface_len = (embed_u8)EMBED_SIZEOF(g_mac),
                                  .network_id_len = 0u,
                                  .dad_counter = 0u};
}

static void stable_into(embed_u8 *out)
{
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = io()->iid, .size = IDEMIP_IID_LEN);
}

// --- the borrow --------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    Iid.clear(EMBED_NULL);
    Iid.seed(EMBED_NULL);
    Iid.stable(EMBED_NULL);
    Iid.temporary(EMBED_NULL);
    Iid.reserved(EMBED_NULL);
}

// A borrow clear never ran on carries no mark, so nothing takes it.
void test_an_uncleared_borrow_is_refused(void)
{
    io()->seed_args.stable_key = g_stable_key;
    io()->seed_args.temporary_key = g_temp_key;
    Iid.seed(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->check_args.iid = g_prefix;
    Iid.reserved(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// RFC 7217 sec 5's F() needs the secret_key, so a call before a seed is refused.
void test_an_identifier_before_a_seed_is_refused(void)
{
    Iid.clear(work);
    aim();
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Iid.temporary(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// RFC 8981 sec 3.3.2: "implementations MUST NOT employ the same secret_key for the generation of stable
// addresses [RFC7217] and the generation of temporary addresses via this algorithm."
//
// RFC 8981 sec 3.3.2: "The secret key SHOULD be of at least 128 bits."
// RFC 8981 sec 3.3.2: "The secret_key MUST NOT be employed for any other purpose than the one discussed in this
// section."
void test_a_seed_needs_two_keys_that_differ(void)
{
    Iid.clear(work);
    io()->seed_args.stable_key = g_stable_key;
    io()->seed_args.temporary_key = g_stable_key;
    Iid.seed(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "one key served both generators");
    io()->seed_args.temporary_key = EMBED_NULL;
    Iid.seed(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->seed_args.stable_key = EMBED_NULL;
    io()->seed_args.temporary_key = g_temp_key;
    Iid.seed(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a refused seed left a key");
}

// Clear zeroes the keys, so a seeded borrow that is cleared again gives nothing.
void test_clear_drops_the_keys(void)
{
    seed_ok();
    Iid.clear(work);
    aim();
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    for (embed_word i = IDEMIP_IID_OFF_CTX + 4u; i < IDEMIP_IID_BORROW; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work[i], "clear left a key octet");
    }
}

// --- RFC 7217 sec 5 ------------------------------------------------------------

// "RID = F(Prefix, Net_Iface, Network_ID, DAD_Counter, secret_key)", and the identifier is the bits of
// the RID "starting from the least significant bit".
//
// RFC 8504 sec 6.3: "nodes follow the procedure in [RFC7217] to generate SLAAC-based addresses, rather than use
// [RFC4862]."
// RFC 7217 sec 5: "F() SHOULD produce an output of at least 64 bits."
void test_the_stable_identifier_is_the_low_64_bits_of_f(void)
{
    static const embed_u8 want[8] = {0xCBu, 0x31u, 0xC2u, 0x40u, 0x73u, 0x5Du, 0x50u, 0x92u};
    seed_ok();
    aim();
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, io()->iid, 8);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->dad_counter);
}

// The bits past the prefix length are not part of the prefix, so they do not move the identifier. A
// length that is not whole octets keeps only its leading bits of the last octet.
void test_only_the_prefix_bits_reach_f(void)
{
    static const embed_u8 want60[8] = {0x92u, 0xC6u, 0xF4u, 0x0Cu, 0x84u, 0xDEu, 0x46u, 0xDDu};
    embed_u8 a[8];
    embed_u8 b[8];
    seed_ok();
    aim();
    stable_into(a);
    io()->gen_args.prefix = g_prefix_clean;
    stable_into(b);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(a, b, 8);

    io()->gen_args.prefix = g_prefix;
    io()->gen_args.prefix_len = 60u;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want60, io()->iid, 8);
}

// The same parameters give the same identifier, which is what makes it stable. A change in any one of
// them gives another. sec 5: "Including the SLAAC prefix in the PRF computation causes the Interface
// Identifier to vary across each prefix".
// RFC 7217 sec 5: "all of the parameters included in the expression below MUST be included when generating an Interface
// Identifier."
void test_each_parameter_moves_the_stable_identifier(void)
{
    static const embed_u8 want_ssid[8] = {0x60u, 0x4Fu, 0x5Eu, 0xDFu, 0x3Eu, 0xF5u, 0xC7u, 0x42u};
    static const embed_u8 want_c1[8] = {0xABu, 0x0Fu, 0x7Cu, 0xDAu, 0x15u, 0x0Bu, 0xF4u, 0x25u};
    embed_u8 base[8];
    embed_u8 again[8];
    embed_u8 other[8];
    seed_ok();
    aim();
    stable_into(base);
    io()->gen_args.now_ms = 99999u;
    stable_into(again);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(base, again, 8, "a stable identifier read the clock");

    aim();
    io()->gen_args.prefix = g_other_prefix;
    stable_into(other);
    TEST_ASSERT_FALSE(idemip_bytes_eq(base, other, 8));

    aim();
    io()->gen_args.net_iface = g_other_mac;
    stable_into(other);
    TEST_ASSERT_FALSE(idemip_bytes_eq(base, other, 8));

    aim();
    io()->gen_args.network_id = g_ssid;
    io()->gen_args.network_id_len = (embed_u8)EMBED_SIZEOF(g_ssid);
    Iid.stable(work);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want_ssid, io()->iid, 8);

    aim();
    io()->gen_args.dad_counter = 1u;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want_c1, io()->iid, 8);
    TEST_ASSERT_EQUAL_UINT8(1u, io()->dad_counter);
}

// sec 6: "hosts MUST limit the number of tentative addresses that are tried". A DAD_Counter past
// IDGEN_RETRIES is refused.
void test_a_dad_counter_past_the_limit_is_refused(void)
{
    seed_ok();
    aim();
    io()->gen_args.dad_counter = (embed_u8)IDEMIP_IID_IDGEN_RETRIES;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->gen_args.dad_counter = (embed_u8)(IDEMIP_IID_IDGEN_RETRIES + 1u);
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->gen_args.dad_counter = (embed_u8)(IDEMIP_SLAAC_TEMP_IDGEN_RETRIES + 1u);
    Iid.temporary(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// Every parameter out of its range is refused: no prefix, a prefix past 128 bits, no Net_Iface, an
// empty or an overlong one, an overlong Network_ID, and a Network_ID length with no octets.
void test_a_parameter_out_of_range_is_refused(void)
{
    static const embed_u8 wide[IDEMIP_IID_NETWORK_ID_MAX + 1u] = {0};
    seed_ok();
    aim();
    io()->gen_args.prefix = EMBED_NULL;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    io()->gen_args.prefix_len = 129u;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    io()->gen_args.prefix_len = 128u;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    aim();
    io()->gen_args.net_iface = EMBED_NULL;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    io()->gen_args.net_iface_len = 0u;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    io()->gen_args.net_iface = wide;
    io()->gen_args.net_iface_len = (embed_u8)(IDEMIP_IID_NET_IFACE_MAX + 1u);
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    io()->gen_args.network_id = wide;
    io()->gen_args.network_id_len = (embed_u8)(IDEMIP_IID_NETWORK_ID_MAX + 1u);
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    aim();
    io()->gen_args.network_id_len = 2u;
    Iid.stable(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(wide, io()->iid, 8, "a refused call left an identifier");
}

// --- RFC 8981 sec 3.3.2 --------------------------------------------------------

// "RID = F(Prefix, Net_Iface, Network_ID, Time, DAD_Counter, secret_key)", under the temporary key.
// The addition of Time "results in (statistically) different IIDs over time".
//
// RFC 8981 sec 3.3.2: "F() MUST also be difficult to reverse,"
// RFC 8981 sec 3.3.2: "F() SHOULD produce an output of at least as many bits as required for the IID."
// RFC 8981 sec 3.3.2: "This parameter SHOULD be employed if some form of 'Network_ID' is available."
void test_the_temporary_identifier_reads_the_clock_and_its_own_key(void)
{
    static const embed_u8 want[8] = {0x63u, 0x3Au, 0x49u, 0x08u, 0xD2u, 0xC4u, 0x1Du, 0x20u};
    embed_u8 stable[8];
    seed_ok();
    aim();
    stable_into(stable);
    Iid.temporary(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, io()->iid, 8);
    TEST_ASSERT_FALSE(idemip_bytes_eq(stable, io()->iid, 8));

    io()->gen_args.now_ms = 1001u;
    Iid.temporary(work);
    TEST_ASSERT_FALSE_MESSAGE(idemip_bytes_eq(want, io()->iid, 8), "a temporary identifier did not move with Time");
}

// --- reserved identifiers ------------------------------------------------------

static embed_bool reserved(const embed_u8 *iid)
{
    io()->check_args.iid = iid;
    Iid.reserved(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->reserved;
}

// RFC 5453 sec 3, Table 1, and RFC 7042 sec 2.2.2's block under the IANA OUI. RFC 5453 sec 2: "such
// reserved interface identifiers MUST NOT be used for autonomous autoconfiguration".
// RFC 7217 sec 5: "The resulting Interface Identifier SHOULD be compared against the reserved IPv6 Interface
// Identifiers [RFC5453] [IANA-RESERVED-IID] and against those Interface Identifiers already employed in an address of
// the same network interface and the same network prefix."
//
// RFC 2526 sec 2: "They MUST NOT be used for unicast addresses assigned to any interface."
void test_the_reserved_ranges(void)
{
    static const embed_u8 zero[8] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 anycast_low[8] = {0xFDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x80u};
    static const embed_u8 anycast_high[8] = {0xFDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    static const embed_u8 below_anycast[8] = {0xFDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x7Fu};
    static const embed_u8 near_anycast[8] = {0xFDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFEu, 0xFFu};
    static const embed_u8 pmipv6[8] = {0x02u, 0x00u, 0x5Eu, 0xFFu, 0xFEu, 0x00u, 0x52u, 0x13u};
    static const embed_u8 eui48_top[8] = {0x02u, 0x00u, 0x5Eu, 0xFFu, 0xFEu, 0xFFu, 0xFFu, 0xFFu};
    static const embed_u8 near_eui48[8] = {0x02u, 0x00u, 0x5Eu, 0xFFu, 0xFDu, 0xFFu, 0xFFu, 0xFFu};
    static const embed_u8 plain[8] = {0x12u, 0x34u, 0x56u, 0x78u, 0x9Au, 0xBCu, 0xDEu, 0xF0u};
    seed_ok();
    TEST_ASSERT_TRUE(reserved(zero));
    TEST_ASSERT_TRUE(reserved(anycast_low));
    TEST_ASSERT_TRUE(reserved(anycast_high));
    TEST_ASSERT_FALSE(reserved(below_anycast));
    TEST_ASSERT_FALSE(reserved(near_anycast));
    // RFC 5453 erratum 5589: the range of RFC 2526 sec 2 for an identifier that is no EUI-64.
    static const embed_u8 other_low[8] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x80u};
    static const embed_u8 other_high[8] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    static const embed_u8 below_other[8] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x7Fu};
    static const embed_u8 between[8] = {0xFEu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x80u};
    TEST_ASSERT_TRUE(reserved(other_low));
    TEST_ASSERT_TRUE(reserved(other_high));
    TEST_ASSERT_FALSE(reserved(below_other));
    TEST_ASSERT_FALSE(reserved(between));
    TEST_ASSERT_TRUE(reserved(pmipv6));
    TEST_ASSERT_TRUE(reserved(eui48_top));
    TEST_ASSERT_FALSE(reserved(near_eui48));
    TEST_ASSERT_FALSE(reserved(plain));

    io()->check_args.iid = EMBED_NULL;
    Iid.reserved(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}
