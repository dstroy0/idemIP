// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the groups of each UDP binding. The examples of RFC 9776 sec 3.2 and of RFC 9777 sec 4.2 are the first
// cases, with the letters of the text: a socket s is a binding, i is an interface, m is a group and a to f are sources.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/udp/udp_group.h"

#include "src/igmp/igmp.h"
#include "src/mld/mld6.h"
#include "support/borrows.h"
#include "support/time_given.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_UDP_GROUP_BORROW + 16))
#define NOW 1000u
#define ADDR 16u

typedef struct
{
    embed_u8 version;
    embed_u8 len; // the octets of an address
    const embed_u8 (*m)[ADDR];
    const embed_u8 (*src)[ADDR];
    unsigned room; // the sources that a record of the interface has room for
} Family;

static embed_u8 *work;
static embed_u8 *igmp_mem;
static embed_u8 *mld_mem;

// Two groups that no range of source-specific multicast has, one that is in it, and the group of each system.
#if IDEMIP_ENABLE_IPV4
static const embed_u8 g_m4[4][ADDR] = {{239u, 1u, 2u, 3u}, {239u, 1u, 2u, 4u}, {232u, 1u, 2u, 3u}, {224u, 0u, 0u, 1u}};
static const embed_u8 g_src4[7][ADDR] = {{192u, 0u, 2u, 0xAu}, {192u, 0u, 2u, 0xBu}, {192u, 0u, 2u, 0xCu},
                                         {192u, 0u, 2u, 0xDu}, {192u, 0u, 2u, 0xEu}, {192u, 0u, 2u, 0xFu},
                                         {192u, 0u, 2u, 0x10u}};
#endif
#if IDEMIP_ENABLE_IPV6
static const embed_u8 g_m6[4][ADDR] = {{0xFFu, 0x15u, [15] = 3u},
                                       {0xFFu, 0x15u, [15] = 4u},
                                       {0xFFu, 0x35u, [12] = 0x80u, [15] = 3u},
                                       {0xFFu, 0x02u, [15] = 1u}};
static const embed_u8 g_src6[7][ADDR] = {
    {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xAu}, {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xBu},
    {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xCu}, {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xDu},
    {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xEu}, {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xFu},
    {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x10u}};
#endif

static const Family g_family[] = {
#if IDEMIP_ENABLE_IPV4
    {4u, 4u, g_m4, g_src4, IDEMIP_IGMP_SOURCES},
#endif
#if IDEMIP_ENABLE_IPV6
    {6u, 16u, g_m6, g_src6, IDEMIP_MLD6_SOURCES},
#endif
};
#define FAMILIES (EMBED_SIZEOF(g_family) / EMBED_SIZEOF(g_family[0]))
static const Family *g_f;

static UdpGroupIo *io(void)
{
    return IDEMIP_UDP_GROUP_IO(work);
}

static void begin(const Family *f)
{
    g_f = f;
    UdpGroup.clear(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
#if IDEMIP_ENABLE_IPV4
    Igmp.clear(igmp_mem);
    io()->bind_args.igmp = igmp_mem;
#endif
#if IDEMIP_ENABLE_IPV6
    Mld6.clear(mld_mem);
    io()->bind_args.mld6 = mld_mem;
#endif
    UdpGroup.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_udp_group);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0xA5, .bytes = IDEMIP_UDP_GROUP_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_UDP_GROUP_BORROW, .val = CANARY, .bytes = 16u);
#if IDEMIP_ENABLE_IPV4
    idemip_test_borrow(&igmp_mem, IDEMIP_IGMP_BORROW, idemip_owner_igmp);
#endif
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&mld_mem, IDEMIP_MLD6_BORROW, idemip_owner_mld6);
#endif
    begin(&g_family[0]);
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_UDP_GROUP_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_UDP_GROUP_BORROW");
    }
}

// The addresses of @p letters, back to back. A letter is a source of RFC 9776 sec 3.2.
static embed_u8 addresses(embed_u8 *out, const char *letters)
{
    embed_u8 n = 0u;
    for (; letters[n] != '\0'; n++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + ((embed_word)n * g_f->len), .src = g_f->src[letters[n] - 'a'],
                   .bytes = g_f->len);
    }
    return n;
}

static IdemIpStatus listen_on(embed_u16 pcb, embed_u8 netif, unsigned m, IdemIpUdpGroupMode mode, const char *letters)
{
    embed_u8 list[8u * ADDR];
    const embed_u8 n = addresses(list, letters);
    io()->listen_args = (UdpGroupListenArgs){.group = g_f->m[m],
                                             .sources = (n != 0u) ? list : EMBED_NULL,
                                             .now_ms = NOW,
                                             .rand = 7u,
                                             .pcb = pcb,
                                             .netif = netif,
                                             .nsrc = n,
                                             .ip_version = g_f->version,
                                             .mode = mode};
#if IDEMIP_ENABLE_IPV4
    GIVE_NOTHING(IDEMIP_IGMP_IO(igmp_mem)->group_args);
#endif
#if IDEMIP_ENABLE_IPV6
    GIVE_NOTHING(IDEMIP_MLD6_IO(mld_mem)->group_args);
#endif
    UdpGroup.listen(work);
#if IDEMIP_ENABLE_IPV4
    EXPECT_GIVEN(IDEMIP_IGMP_IO(igmp_mem)->group_args, NOW, 7u, "the group of igmp");
#endif
#if IDEMIP_ENABLE_IPV6
    EXPECT_GIVEN(IDEMIP_MLD6_IO(mld_mem)->group_args, NOW, 7u, "the group of mld6");
#endif
    return io()->status;
}

static IdemIpStatus listen(embed_u16 pcb, IdemIpUdpGroupMode mode, const char *letters)
{
    return listen_on(pcb, 0u, 0u, mode, letters);
}

static embed_bool takes_on(embed_u16 pcb, embed_u8 netif, unsigned m, char source)
{
    io()->takes_args = (UdpGroupTakesArgs){
        .group = g_f->m[m], .source = g_f->src[source - 'a'], .pcb = pcb, .netif = netif, .ip_version = g_f->version};
    UdpGroup.takes(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->taken;
}

// The binding takes the datagrams of the sources in @p letters, of a to g, and of no other.
static void takes_only(embed_u16 pcb, const char *letters)
{
    for (char source = 'a'; source <= 'g'; source++)
    {
        embed_bool want = EMBED_FALSE;
        for (const char *one = letters; *one != '\0'; one++)
        {
            want = (embed_bool)(want || *one == source);
        }
        TEST_ASSERT_EQUAL_MESSAGE(want, takes_on(pcb, 0u, 0u, source), "the source list of the binding");
    }
}

// The interface takes a datagram of @p source to group @p m.
static embed_bool interface_takes(embed_u8 netif, unsigned m, char source)
{
#if IDEMIP_ENABLE_IPV4
    if (g_f->version == 4u)
    {
        // Explicit cast narrows the read to its width.
        IDEMIP_IGMP_IO(igmp_mem)->group_args = (IgmpGroupArgs){
            .group = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_f->m[m], .width = MMGR_ENDIAN_32),
            .source = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_f->src[source - 'a'],
                                            .width = MMGR_ENDIAN_32),
            .netif = netif};
        Igmp.find(igmp_mem);
        return (embed_bool)(IDEMIP_IGMP_IO(igmp_mem)->status == IDEMIP_OK);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    IDEMIP_MLD6_IO(mld_mem)->group_args =
        (Mld6GroupArgs){.group = g_f->m[m], .source = g_f->src[source - 'a'], .netif = netif};
    Mld6.find(mld_mem);
    return (embed_bool)(IDEMIP_MLD6_IO(mld_mem)->status == IDEMIP_OK);
#else
    return EMBED_FALSE;
#endif
}

static void interface_takes_only(const char *letters)
{
    for (char source = 'a'; source <= 'g'; source++)
    {
        embed_bool want = EMBED_FALSE;
        for (const char *one = letters; *one != '\0'; one++)
        {
            want = (embed_bool)(want || *one == source);
        }
        TEST_ASSERT_EQUAL_MESSAGE(want, interface_takes(0u, 0u, source), "the source list of the interface");
    }
}

// --- the examples of the text --------------------------------------------------

// RFC 9776 sec 3.2: "if a packet arrives on interface i, destined to multicast address m, with source address a, it
// will be delivered on socket s1 but not on socket s2."
//
// RFC 4607 sec 4.2: "An incoming datagram destined to an SSM address MUST be delivered by the IP module to all sockets
// that have indicated (via Subscribe) a desire to receive data that matches the datagram's source address, destination
// address, and arriving interface."
// RFC 4607 sec 4.2: "It MUST NOT be delivered to other sockets."
// RFC 4607 sec 4.2: "A host that supports the SSM service model MUST implement the host portion of [IGMPv3] for IPv4
// and [MLDv2] for IPv6."
void test_two_bindings_have_their_own_sources(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        // The record of an interface has room for the union in a build whose bound is that large.
        const embed_bool whole = (embed_bool)(g_f->room >= 4u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(1u, IDEMIP_UDP_GROUP_INCLUDE, whole ? "abc" : "a"));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(2u, IDEMIP_UDP_GROUP_INCLUDE, whole ? "bcd" : "b"));
        TEST_ASSERT_EQUAL_UINT8(2u, io()->records);
        takes_only(1u, whole ? "abc" : "a");
        takes_only(2u, whole ? "bcd" : "b");
        takes_only(3u, "");
        interface_takes_only(whole ? "abcd" : "ab");
        // A second listen of a binding takes the place of its first one.
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(1u, IDEMIP_UDP_GROUP_INCLUDE, "a"));
        TEST_ASSERT_EQUAL_UINT8(2u, io()->records);
        takes_only(1u, "a");
        interface_takes_only(whole ? "abcd" : "ab");
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(2u, IDEMIP_UDP_GROUP_INCLUDE, ""));
        TEST_ASSERT_EQUAL_UINT8(1u, io()->records);
        takes_only(2u, "");
        interface_takes_only("a");
    }
}

// The example of sec 3.2 with three bindings in EXCLUDE and INCLUDE mode. RFC 5790 keeps the list of the interface
// empty, so the interface takes each source, and each binding still has its own list.
//
// RFC 9776 sec 3.2: "An implementation MUST NOT use an EXCLUDE interface record to represent a group when all sockets
// for this group are in INCLUDE state." RFC 9777 sec 4.2: "An implementation MUST NOT use an EXCLUDE interface record
// for a multicast address if all sockets for this multicast address are in INCLUDE state."
void test_a_binding_that_excludes_sources(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(1u, IDEMIP_UDP_GROUP_EXCLUDE, "abcd"));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(2u, IDEMIP_UDP_GROUP_EXCLUDE, "bcde"));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(3u, IDEMIP_UDP_GROUP_INCLUDE, "d"));
        takes_only(1u, "efg");
        takes_only(2u, "afg");
        takes_only(3u, "d");
        interface_takes_only("abcdefg");
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(4u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        takes_only(4u, "abcdefg");
        // With the last EXCLUDE gone, the interface has the sources of the one that is left.
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(1u, IDEMIP_UDP_GROUP_INCLUDE, ""));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(2u, IDEMIP_UDP_GROUP_INCLUDE, ""));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(4u, IDEMIP_UDP_GROUP_INCLUDE, ""));
        interface_takes_only("d");
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(3u, IDEMIP_UDP_GROUP_INCLUDE, ""));
        interface_takes_only("");
        TEST_ASSERT_EQUAL_UINT8(0u, io()->records);
        // One that is not there ends with no error (sec 3.1: "the request is ignored").
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(3u, IDEMIP_UDP_GROUP_INCLUDE, ""));
    }
}

// A record is of one group on one interface.
void test_a_record_is_of_its_group_and_its_interface(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen_on(1u, 0u, 0u, IDEMIP_UDP_GROUP_INCLUDE, "a"));
        TEST_ASSERT_FALSE(takes_on(1u, 0u, 1u, 'a'));
#if IDEMIP_NETIF_COUNT > 1
        TEST_ASSERT_FALSE(takes_on(1u, 1u, 0u, 'a'));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen_on(1u, 1u, 0u, IDEMIP_UDP_GROUP_INCLUDE, "b"));
        TEST_ASSERT_TRUE(takes_on(1u, 1u, 0u, 'b'));
        TEST_ASSERT_FALSE(takes_on(1u, 0u, 0u, 'b'));
        TEST_ASSERT_TRUE(interface_takes(0u, 0u, 'a'));
        TEST_ASSERT_FALSE(interface_takes(0u, 0u, 'b'));
#endif
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen_on(1u, 0u, 1u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        TEST_ASSERT_TRUE(takes_on(1u, 0u, 1u, 'c'));
        TEST_ASSERT_FALSE(takes_on(1u, 0u, 0u, 'c'));
    }
}

// RFC 1112 sec 7.2 has each host in the all-hosts group, and RFC 4291 sec 2.8 each node in the all-nodes groups. No
// binding asks for one, and each one gets its datagrams.
void test_each_binding_takes_the_group_of_all_systems(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        TEST_ASSERT_TRUE(takes_on(1u, 0u, 3u, 'a'));
    }
}

// --- the limits ------------------------------------------------------------------

// RFC 9776 sec 3.2: "If system resource limits are reached when an interface state source-list is calculated, an error
// MUST be returned to the application that requested the operation."
// RFC 9777 sec 4.2: "If system resource limits are reached when a per-interface state source-list is calculated, an
// error MUST be returned to the application which requested the operation."
void test_a_list_that_no_interface_has_room_for_changes_nothing(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        embed_u8 list[(embed_word)IDEMIP_UDP_GROUP_SOURCE_BYTES];
        mmgr_buf_zero(list, EMBED_SIZEOF(list));
        const unsigned most = (unsigned)(EMBED_SIZEOF(list) / g_f->len);
        const unsigned n = (g_f->room < most) ? g_f->room : most;
        for (unsigned k = 0u; k < n; k++)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = list + ((embed_word)k * g_f->len), .src = g_f->src[0],
                       .bytes = g_f->len);
            list[((embed_u32)k * g_f->len) + g_f->len - 1u] = (embed_u8)(0x80u + k);
        }
        io()->listen_args = (UdpGroupListenArgs){.group = g_f->m[0],
                                                 .sources = list,
                                                 .now_ms = NOW,
                                                 .pcb = 1u,
                                                 .nsrc = (embed_u8)n,
                                                 .ip_version = g_f->version};
        UdpGroup.listen(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        // One more source fits in the list of a binding, and not in the one of the interface.
        const IdemIpStatus want = (n == g_f->room) ? IDEMIP_ERR : IDEMIP_OK;
        TEST_ASSERT_EQUAL_INT(want, listen(2u, IDEMIP_UDP_GROUP_INCLUDE, "a"));
        TEST_ASSERT_EQUAL(want == IDEMIP_OK, takes_on(2u, 0u, 0u, 'a'));
        TEST_ASSERT_EQUAL(want == IDEMIP_OK, interface_takes(0u, 0u, 'a'));
        TEST_ASSERT_EQUAL_UINT8((want == IDEMIP_OK) ? 2u : 1u, io()->records);
        // A source that the interface has already needs no more room.
        io()->listen_args = (UdpGroupListenArgs){
            .group = g_f->m[0], .sources = list, .now_ms = NOW, .pcb = 3u, .nsrc = 1u, .ip_version = g_f->version};
        UdpGroup.listen(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
}

// A list that is too long for the interface by itself is refused, whether the group has another binding or not.
void test_a_list_longer_than_the_one_of_the_interface_is_refused(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        embed_u8 list[(embed_word)IDEMIP_UDP_GROUP_SOURCE_BYTES + ADDR];
        mmgr_buf_zero(list, EMBED_SIZEOF(list));
        const unsigned n = g_f->room + 1u;
        for (unsigned k = 0u; k < n && ((embed_word)k + 1u) * g_f->len <= EMBED_SIZEOF(list); k++)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = list + ((embed_word)k * g_f->len), .src = g_f->src[0],
                       .bytes = g_f->len);
            list[((embed_u32)k * g_f->len) + g_f->len - 1u] = (embed_u8)(0x80u + k);
        }
        for (unsigned others = 0u; others < 2u; others++)
        {
            io()->listen_args = (UdpGroupListenArgs){.group = g_f->m[0],
                                                     .sources = list,
                                                     .now_ms = NOW,
                                                     .pcb = 1u,
                                                     .nsrc = (embed_u8)n,
                                                     .ip_version = g_f->version};
            UdpGroup.listen(work);
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
            TEST_ASSERT_EQUAL_UINT8(others, io()->records);
            TEST_ASSERT_EQUAL(others != 0u, interface_takes(0u, 0u, 'a'));
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(2u, IDEMIP_UDP_GROUP_INCLUDE, "a"));
        }
    }
}

// The interface takes each source while one binding excludes, so it has no list then. The lists of the others still
// need room, because that binding can leave at any time and no leave is refused.
void test_a_binding_can_always_leave(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        embed_u8 list[(embed_word)IDEMIP_UDP_GROUP_SOURCE_BYTES];
        const unsigned most = (unsigned)(EMBED_SIZEOF(list) / g_f->len);
        const unsigned n = (g_f->room < most) ? g_f->room : most;
        for (unsigned k = 0u; k < n; k++)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = list + ((embed_word)k * g_f->len), .src = g_f->src[0],
                       .bytes = g_f->len);
            list[((embed_u32)k * g_f->len) + g_f->len - 1u] = (embed_u8)(0x80u + k);
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(9u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        io()->listen_args = (UdpGroupListenArgs){.group = g_f->m[0],
                                                 .sources = list,
                                                 .now_ms = NOW,
                                                 .pcb = 1u,
                                                 .nsrc = (embed_u8)n,
                                                 .ip_version = g_f->version};
        UdpGroup.listen(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_INT((n == g_f->room) ? IDEMIP_ERR : IDEMIP_OK, listen(2u, IDEMIP_UDP_GROUP_INCLUDE, "a"));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(9u, IDEMIP_UDP_GROUP_INCLUDE, ""));
        TEST_ASSERT_FALSE(interface_takes(0u, 0u, 'g'));
        TEST_ASSERT_FALSE(takes_on(9u, 0u, 0u, 'g'));
    }
}

// A binding whose list is too long, and a table with no row.
void test_a_record_with_no_room_is_refused(void)
{
    static embed_u8 list[(embed_word)IDEMIP_UDP_GROUP_SOURCE_BYTES + ADDR];
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        for (embed_word k = 0u; k < EMBED_SIZEOF(list); k++)
        {
            list[k] = (embed_u8)(1u + (k / g_f->len));
        }
        io()->listen_args = (UdpGroupListenArgs){.group = g_f->m[0],
                                                 .sources = list,
                                                 .now_ms = NOW,
                                                 .pcb = 1u,
                                                 .nsrc = (embed_u8)((IDEMIP_UDP_GROUP_SOURCE_BYTES / g_f->len) + 1u),
                                                 .ip_version = g_f->version,
                                                 .mode = IDEMIP_UDP_GROUP_EXCLUDE};
        UdpGroup.listen(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        for (embed_u16 pcb = 0u; pcb < IDEMIP_UDP_GROUP_RECORDS; pcb++)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(pcb, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, listen(1000u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(0u, IDEMIP_UDP_GROUP_INCLUDE, ""));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen(1000u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
    }
}

// The group table of the interface can be full too, and a retry can then work.
void test_a_full_group_table_holds_a_listen_up(void)
{
#if IDEMIP_ENABLE_IPV4
    begin(&g_family[0]);
    for (embed_u32 k = 0u; k < IDEMIP_IGMP_GROUPS; k++)
    {
        IDEMIP_IGMP_IO(igmp_mem)->group_args = (IgmpGroupArgs){.group = 0xEF000100u + k, .now_ms = NOW};
        Igmp.join(igmp_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(igmp_mem)->status);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, listen(1u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
    TEST_ASSERT_EQUAL_UINT8(0u, io()->records);
    TEST_ASSERT_FALSE(takes_on(1u, 0u, 0u, 'a'));
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 4607 sec 4.1: "the host's operating system SHOULD return an error to an application that makes a
// non-source-specific request to receive multicast sent to an SSM destination address."
//
// RFC 4607 sec 4.2: "It MUST also conform to the IGMPv3/MLDv2 behavior described in [GMP-SSM]."
void test_a_channel_needs_its_source(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        const IdemIpStatus want = IDEMIP_ENABLE_SSM ? IDEMIP_ERR : IDEMIP_OK;
        TEST_ASSERT_EQUAL_INT(want, listen_on(1u, 0u, 2u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        TEST_ASSERT_EQUAL(want == IDEMIP_OK, takes_on(1u, 0u, 2u, 'a'));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen_on(1u, 0u, 2u, IDEMIP_UDP_GROUP_INCLUDE, "a"));
        TEST_ASSERT_TRUE(takes_on(1u, 0u, 2u, 'a'));
        TEST_ASSERT_FALSE(takes_on(1u, 0u, 2u, 'b'));
    }
}

// --- the end of a binding ----------------------------------------------------------

void test_a_binding_that_closes_leaves_its_groups(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen_on(1u, 0u, 0u, IDEMIP_UDP_GROUP_INCLUDE, "a"));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen_on(1u, 0u, 1u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, listen_on(2u, 0u, 0u, IDEMIP_UDP_GROUP_INCLUDE, "b"));
        io()->drop_args = (UdpGroupDropArgs){.now_ms = NOW, .rand = 7u, .pcb = 1u};
        UdpGroup.drop(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_UINT8(1u, io()->records);
        interface_takes_only("b");
        TEST_ASSERT_FALSE(interface_takes(0u, 1u, 'a'));
        takes_only(1u, "");
        takes_only(2u, "b");
        UdpGroup.drop(work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io()->status, "a binding with no group closes too");
    }
}

// --- the operands --------------------------------------------------------------------

void test_operands_that_no_record_can_have(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        const UdpGroupListenArgs good = {.group = g_f->m[0],
                                         .sources = g_f->src[0],
                                         .now_ms = NOW,
                                         .pcb = 1u,
                                         .nsrc = 1u,
                                         .ip_version = g_f->version};
        UdpGroupListenArgs bad[6];
        for (embed_word k = 0u; k < 6u; k++)
        {
            bad[k] = good;
        }
        bad[0].group = EMBED_NULL;
        bad[1].sources = EMBED_NULL;
        bad[2].netif = IDEMIP_NETIF_COUNT;
        bad[3].ip_version = 5u;
        bad[4].group = g_f->src[1]; // it is no group
        bad[5].mode = (IdemIpUdpGroupMode)2;
        for (embed_word k = 0u; k < 6u; k++)
        {
            io()->listen_args = bad[k];
            UdpGroup.listen(work);
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
            TEST_ASSERT_EQUAL_UINT8(0u, io()->records);
        }
        io()->listen_args = good;
        UdpGroup.listen(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        const UdpGroupTakesArgs asks[4] = {
            {.source = g_f->src[0], .pcb = 1u, .ip_version = g_f->version},
            {.group = g_f->m[0], .pcb = 1u, .ip_version = g_f->version},
            {.group = g_f->m[0], .source = g_f->src[0], .pcb = 1u, .ip_version = 5u},
            {.group = g_f->m[0], .source = g_f->src[0], .pcb = 1u, .ip_version = g_f->version},
        };
        for (embed_word k = 0u; k < 4u; k++)
        {
            io()->takes_args = asks[k];
            UdpGroup.takes(work);
            TEST_ASSERT_EQUAL_INT((k == 3u) ? IDEMIP_OK : IDEMIP_ERR, io()->status);
            TEST_ASSERT_EQUAL(k == 3u, io()->taken);
        }
    }
}

// A version whose group table is not bound has no record.
void test_a_version_with_no_group_table(void)
{
    for (embed_word i = 0u; i < FAMILIES; i++)
    {
        begin(&g_family[i]);
        io()->bind_args = (UdpGroupBindArgs){0};
        UdpGroup.bind(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, listen(1u, IDEMIP_UDP_GROUP_EXCLUDE, ""));
        TEST_ASSERT_EQUAL_UINT8(0u, io()->records);
    }
}

static void (*const g_entries[])(embed_u8 *) = {idemip_udp_group_bind, idemip_udp_group_listen, idemip_udp_group_drop,
                                                idemip_udp_group_takes};

void test_a_borrow_that_is_not_ready_is_refused(void)
{
    UdpGroup.clear(EMBED_NULL);
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_entries) / EMBED_SIZEOF(g_entries[0]); i++)
    {
        g_entries[i](EMBED_NULL);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_UDP_GROUP_BORROW);
        g_entries[i](work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    // A clear with no bind after it.
    UdpGroup.clear(work);
    for (embed_word i = 1u; i < EMBED_SIZEOF(g_entries) / EMBED_SIZEOF(g_entries[0]); i++)
    {
        g_entries[i](work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
}
