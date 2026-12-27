// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_sizes.c
 * @brief Print every borrow and their sum, as the compiler computed them.
 *
 * The whole .bss cost of this library is the sum below, and it is the compiler's arithmetic over
 * idemip_config.h rather than a figure anyone maintains by hand. A borrow moves whenever a unit's
 * context or one of its counts moves, so this is run rather than remembered.
 *
 * It includes src/idemip.h and not only src/idemip_config.h, and the extra header is not for the
 * numbers: the config alone would print every one of them. This target is built in every capability
 * set, and nothing in the library includes the front door, so without this line src/idemip.h is
 * compiled by test_loopback and the bench, both of which need IPV4 and TCP and UDP - two of the
 * thirteen sets. A unit added to the front door and not gated correctly would break the other
 * eleven and be found by nobody. tools/dev_env/guards.py says the front door NAMES every namespace;
 * this says naming them all still compiles wherever the library does.
 */

#include "src/idemip.h"

#include "test/support/idemip_os.h"

#define NAME_WIDTH 28u
#define VALUE_WIDTH 7u
#define INDENT 2u

/** @brief Write a name and its value: the name from the left of its cell, and the value to the right of its own. */
static void cell(const char *name, embed_u16 name_len, embed_u64 value)
{
    char line[80];
    char digits[24];
    const mmgr_field name_spec[] = {TEXT_LIT("  "), {MMGR_FK_LIT, 0u, name_len, name}, MMGR_END};
    const embed_word name_end =
        EMBED_CALL(numer.build, NumerosCfg, .out = line, .cap = EMBED_SIZEOF(line), .spec = name_spec);
    const embed_word value_len = TEXT_BUILD(digits, TEXT_SPEC(MMGR_U64), MMGR_VU64(value));
    const embed_word space = idemip_os_pad(line, EMBED_SIZEOF(line), INDENT, name_end, NAME_WIDTH);
    const embed_word lead = (value_len < VALUE_WIDTH) ? VALUE_WIDTH - value_len : 0u;
    const embed_word end = idemip_os_pad(line, EMBED_SIZEOF(line), space, space, 1u + lead);
    (void)idemip_os_write(IDEMIP_OS_OUT, line, end);
    (void)idemip_os_write(IDEMIP_OS_OUT, digits, value_len);
}

#define SAY(text_) (void)IDEMIP_OS_SAY(IDEMIP_OS_OUT, text_)
#define ROW(name)                                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        cell(#name, (embed_u16)(EMBED_SIZEOF(#name) - 1u), (name));                                                    \
        SAY("\n");                                                                                                     \
    } while (0)

int main(void)
{
    SAY("idemIP borrows, at the counts in idemip_config.h\n\n");

    SAY("shared, one table across every interface:\n");
    ROW(IDEMIP_NETIF_BORROW);
    ROW(IDEMIP_LOOPIF_BORROW);
    ROW(IDEMIP_ARP_BORROW);
    ROW(IDEMIP_IP4_ROUTE_BORROW);
    ROW(IDEMIP_IP4_FORWARD_BORROW);
    ROW(IDEMIP_IP6_FORWARD_BORROW);
    ROW(IDEMIP_IP4_REASS_BORROW);
    ROW(IDEMIP_IP4_FRAG_BORROW);
    ROW(IDEMIP_IP4_IDENT_BORROW);
    ROW(IDEMIP_IGMP_BORROW);
    ROW(IDEMIP_IP6_REASS_BORROW);
    ROW(IDEMIP_IP6_FRAG_BORROW);
    ROW(IDEMIP_IP6_IDENT_BORROW);
    ROW(IDEMIP_MLD6_BORROW);
    ROW(IDEMIP_ICMP_IN_BORROW);
    ROW(IDEMIP_ICMP6_IN_BORROW);
    ROW(IDEMIP_ICMP_PROBE_BORROW);
    ROW(IDEMIP_RAW_PCB_BORROW);
    ROW(IDEMIP_UDP_PCB_BORROW);
    ROW(IDEMIP_UDP_GROUP_BORROW);
    ROW(IDEMIP_UDPLITE_BORROW);
    ROW(IDEMIP_TCP_PCB_BORROW);
    ROW(IDEMIP_TCP_IN_BORROW);
    ROW(IDEMIP_TCP_OUT_BORROW);
    ROW(IDEMIP_TCP_ISN_BORROW);
    ROW(IDEMIP_TCP_AO_BORROW);
    ROW(IDEMIP_IP4_ADDR_BORROW);
    ROW(IDEMIP_IP6_ADDR_BORROW);
    ROW(IDEMIP_IP6_SELECT_BORROW);
    ROW(IDEMIP_PMTU4_BORROW);
    ROW(IDEMIP_DNS_BORROW);
    ROW(IDEMIP_TIMEOUTS_BORROW);
    ROW(IDEMIP_TICK_BORROW);
    ROW(IDEMIP_DISPATCH_BORROW);
    ROW(IDEMIP_OUTPUT_BORROW);
    ROW(IDEMIP_FORWARD_BORROW);
    ROW(IDEMIP_STATS_BORROW);
    ROW(IDEMIP_VLAN_BORROW);
    ROW(IDEMIP_ETHIP6_BORROW);
    cell("= IDEMIP_SHARED_BORROW", (embed_u16)(EMBED_SIZEOF("= IDEMIP_SHARED_BORROW") - 1u), IDEMIP_SHARED_BORROW);
    SAY("\n\n");

    SAY("per interface, taken IDEMIP_NETIF_COUNT times:\n");
    ROW(IDEMIP_PHY_BORROW);
    ROW(IDEMIP_DMA_BORROW);
    ROW(IDEMIP_ND6_BORROW);
    ROW(IDEMIP_ACD_BORROW);
    ROW(IDEMIP_AUTOIP_BORROW);
    ROW(IDEMIP_DHCP4_BORROW);
    ROW(IDEMIP_IP4_CONFIG_BORROW);
    ROW(IDEMIP_DHCP6_BORROW);
    ROW(IDEMIP_IP6_CONFIG_BORROW);
    ROW(IDEMIP_IP6_SUBNETS_BORROW);
    ROW(IDEMIP_RESOLVER_BORROW);
    ROW(IDEMIP_DAD_BORROW);
    ROW(IDEMIP_SLAAC_BORROW);
    ROW(IDEMIP_NDP_BORROW);
    ROW(IDEMIP_RDNSS_BORROW);
    ROW(IDEMIP_DNSSL_BORROW);
    ROW(IDEMIP_NAT64_BORROW);
    ROW(IDEMIP_PD_PREFERRED_BORROW);
    ROW(IDEMIP_RA_BORROW);
    ROW(IDEMIP_IRDP_ROUTER_BORROW);
    ROW(IDEMIP_IRDP_HOST_BORROW);
    cell("= IDEMIP_PER_NETIF_BORROW", (embed_u16)(EMBED_SIZEOF("= IDEMIP_PER_NETIF_BORROW") - 1u),
         IDEMIP_PER_NETIF_BORROW);
    (void)IDEMIP_OS_PRINT(IDEMIP_OS_OUT, TEXT_SPEC(TEXT_LIT("  x "), MMGR_U32, TEXT_LIT("\n\n")),
                          MMGR_VU32((embed_u32)IDEMIP_NETIF_COUNT));

    ROW(IDEMIP_TOTAL_BORROW);

    SAY("\nfor each socket that takes UDP fragments, and not in the total:\n");
    ROW(IDEMIP_UDP_REASS_BORROW);
    ROW(IDEMIP_UDP_OUT_BORROW);

    (void)IDEMIP_OS_PRINT(IDEMIP_OS_OUT,
                          TEXT_SPEC(TEXT_LIT("\nnot counted: the driver's frame buffers ("), MMGR_U32,
                                    TEXT_LIT(" octets each, stride "), MMGR_U64, TEXT_LIT("),\n")),
                          MMGR_VU32((embed_u32)IDEMIP_DMA_FRAME_MAX), MMGR_VU64((embed_u64)IDEMIP_DMA_BUF_STRIDE));
    SAY("             and the caller's stack.\n");
    return 0;
}
