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
 * tools/ is exempt from the src/ style rules, so this reads as plain host C.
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

#include <stdio.h>

#define ROW(name) printf("  %-28s %7lu\n", #name, (unsigned long)(name))

int main(void)
{
    printf("idemIP borrows, at the counts in idemip_config.h\n\n");

    printf("shared, one table across every interface:\n");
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
    ROW(IDEMIP_STATS_BORROW);
    ROW(IDEMIP_VLAN_BORROW);
    ROW(IDEMIP_ETHIP6_BORROW);
    printf("  %-28s %7lu\n\n", "= IDEMIP_SHARED_BORROW", (unsigned long)IDEMIP_SHARED_BORROW);

    printf("per interface, taken IDEMIP_NETIF_COUNT times:\n");
    ROW(IDEMIP_PHY_BORROW);
    ROW(IDEMIP_DMA_BORROW);
    ROW(IDEMIP_ND6_BORROW);
    ROW(IDEMIP_ACD_BORROW);
    ROW(IDEMIP_AUTOIP_BORROW);
    ROW(IDEMIP_PMTU6_BORROW);
    ROW(IDEMIP_DHCP4_BORROW);
    ROW(IDEMIP_DHCP6_BORROW);
    ROW(IDEMIP_DAD_BORROW);
    ROW(IDEMIP_SLAAC_BORROW);
    ROW(IDEMIP_RDNSS_BORROW);
    ROW(IDEMIP_NAT64_BORROW);
    ROW(IDEMIP_PD_PREFERRED_BORROW);
    ROW(IDEMIP_RA_BORROW);
    ROW(IDEMIP_IRDP_ROUTER_BORROW);
    ROW(IDEMIP_IRDP_HOST_BORROW);
    printf("  %-28s %7lu  x %u\n\n", "= IDEMIP_PER_NETIF_BORROW",
           (unsigned long)IDEMIP_PER_NETIF_BORROW, (unsigned)IDEMIP_NETIF_COUNT);

    printf("  %-28s %7lu\n", "IDEMIP_TOTAL_BORROW", (unsigned long)IDEMIP_TOTAL_BORROW);

    printf("\nfor each socket that takes UDP fragments, and not in the total:\n");
    ROW(IDEMIP_UDP_REASS_BORROW);

    printf("\nnot counted: the driver's frame buffers (%u octets each, stride %lu),\n",
           (unsigned)IDEMIP_DMA_FRAME_MAX, (unsigned long)IDEMIP_DMA_BUF_STRIDE);
    printf("             and the caller's stack.\n");
    return 0;
}
