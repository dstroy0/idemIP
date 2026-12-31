// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip.h
 * @brief The one header an application includes: every unit's namespace, borrow map and constant.
 *
 * This file adds no type, no macro and no call of its own. It includes the public header of each
 * unit and states what a caller allocates, in what order it clears and binds, and what one tick
 * does. Each included header carries its own capability gate, so a header whose capability is off
 * contributes nothing.
 *
 * WHAT THE CALLER ALLOCATES
 * -------------------------
 * One MMgr cell per borrow, sized by that unit's IDEMIP_<UNIT>_BORROW, from a LocusCarcerum site the
 * program declares over its own pool. The library allocates nothing and holds no file-scope mutable,
 * so the whole footprint is these cells. IDEMIP_TOTAL_BORROW is their sum:
 * IDEMIP_SHARED_BORROW for the units holding one table across every interface, plus
 * IDEMIP_NETIF_COUNT times IDEMIP_PER_NETIF_BORROW for the units the RFC puts on one interface.
 * tools/idemip_sizes.c prints every term and the sum the compiler computed. Each cell also costs the
 * pool two words beyond its payload, and a cellblock holds at most MMGR_CARCER_BYTES_MAX bytes.
 *
 * Each cell counts to its unit's owner. src/idemip_owners.h lists them as IDEMIP_OWNERS, and the
 * program splices that list into the one MMGR_OWNERS it declares.
 *
 * Two further buffer sets are the DRIVER's frame storage and are in no borrow, so IDEMIP_TOTAL_BORROW
 * does not count them: IDEMIP_RX_DESCRIPTORS and IDEMIP_TX_DESCRIPTORS buffers of
 * IDEMIP_DMA_BUF_STRIDE octets each, one pair per interface. Each set is its own ParsMemoriaeInternae
 * pool, which MMGR_ALIGN_BYTES puts on a cache line, and the program passes the pool's storage array
 * to Dma.bind. Dma.bind refuses a base that does not start on a cache line.
 *
 * A program also defines the host hooks MMgr calls. The turnstiles call embed_word_wait,
 * embed_word_wake and embed_clock_ns. The temporary tier calls embed_thread_place where the build
 * sets MMGR_CARCER_REGIONS above 0.
 *
 * THE ORDER
 * ---------
 * 1. clear   every unit that exports a `clear`, on its own borrow. Every other entry of that unit
 *            refuses a borrow clear has not run on, because a zeroed borrow reads a list link as
 *            index zero rather than as that unit's terminator.
 * 2. bind    Phy.bind takes the IdemIpPhyDriver and its Clause 22 management address; Dma.bind
 *            takes the same driver and the two buffer arrays; Netif.bind takes the phy borrow, the
 *            hardware address and the link MTU. Netif.set_addr4 takes the address, mask and
 *            gateway. TcpIsn.seed takes the RFC 6528 sec 3 secret.
 * 3. tick    the three stages below, in order, on a millisecond clock the caller
 *            reads once per pass: drain receive, run each service's timers, flush deferred
 *            transmit. A later stage consumes what an earlier one produced.
 *
 * Every entry is `void (*const)(embed_u8 *work)` and reports OK, BUSY or ERR in its
 * operand block. Nothing blocks: BUSY is a retry on a later tick, ERR is not.
 *
 * Millisecond deadlines wrap, so every comparison against one is the signed-difference form
 * `(embed_i32)(a - b) >= 0` and never a plain less-than.
 *
 * A WORKED EXAMPLE
 * ----------------
 *   #include "src/idemip.h"
 *
 *   // the program's memory: one pool, one site over it, and the owner table with idemIP's owners. A release zeroes the
 *   // cell, and idemIP zeroes no key by itself
 *   ParsMemoriaeInternae(net_pool, IDEMIP_TOTAL_BORROW + 1024u);
 *   LocusCarcerum(net_site, MMGR_MAXIMUM_SECURITY(net_pool));
 *   MMGR_OWNERS(IDEMIP_OWNERS)
 *
 *   // the driver's frame storage, not a borrow: one line-aligned pool each
 *   ParsMemoriaeInternae(rx_bufs, IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE);
 *   ParsMemoriaeInternae(tx_bufs, IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE);
 *
 *   static embed_u8 *phy_w, *dma_w, *netif_w, *arp_w, *reass_w, *icmp_w, *udp_w, *stats_w;
 *   static embed_u8 *timeouts_w, *dispatch_w, *tick_w;
 *
 *   static const embed_u8 mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 1};
 *
 *   static embed_u8 *take(embed_word bytes, const CellOwner *owner)
 *   {
 *       return net_site.net_pool.persistent_buf_alloc(bytes, owner);
 *   }
 *
 *   void net_start(const IdemIpPhyDriver *drv)
 *   {
 *       // the borrows, one cell each. A program with TcpIsn, TcpAo or another borrow with a key takes that one first,
 *       // so the key is at the start of the pool, and the temporary work is at the other end
 *       phy_w = take(IDEMIP_PHY_BORROW, idemip_owner_phy);
 *       dma_w = take(IDEMIP_DMA_BORROW, idemip_owner_dma);
 *       netif_w = take(IDEMIP_NETIF_BORROW, idemip_owner_netif);
 *       arp_w = take(IDEMIP_ARP_BORROW, idemip_owner_arp);
 *       reass_w = take(IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
 *       icmp_w = take(IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
 *       udp_w = take(IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
 *       stats_w = take(IDEMIP_STATS_BORROW, idemip_owner_stats);
 *       timeouts_w = take(IDEMIP_TIMEOUTS_BORROW, idemip_owner_timeouts);
 *       dispatch_w = take(IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
 *       tick_w = take(IDEMIP_TICK_BORROW, idemip_owner_tick);
 *
 *       // a cell's bytes are as the pool left them, and phy exports no clear, so its cell is
 *       // zeroed here before bind writes it
 *       EMBED_CALL(memor.set, MemoriaCfg, .dst = phy_w, .val = 0, .bytes = IDEMIP_PHY_BORROW);
 *       Dma.clear(dma_w);
 *       Netif.clear(netif_w);
 *       ArpTable.clear(arp_w);
 *       Ip4Reass.clear(reass_w);
 *       IcmpIn.clear(icmp_w);
 *       UdpPcb.clear(udp_w);
 *       Stats.clear(stats_w);
 *
 *       IDEMIP_PHY_IO(phy_w)->bind_args.drv = drv;
 *       IDEMIP_PHY_IO(phy_w)->bind_args.addr = 1u;
 *       Phy.bind(phy_w);
 *
 *       IDEMIP_DMA_IO(dma_w)->bind_args.drv = drv;
 *       IDEMIP_DMA_IO(dma_w)->bind_args.rx_base = mmgr_pars_storage_rx_bufs;
 *       IDEMIP_DMA_IO(dma_w)->bind_args.tx_base = mmgr_pars_storage_tx_bufs;
 *       Dma.bind(dma_w);
 *
 *       IDEMIP_NETIF_IO(netif_w)->bind_args.index = 0u;
 *       IDEMIP_NETIF_IO(netif_w)->bind_args.phy = phy_w;
 *       IDEMIP_NETIF_IO(netif_w)->bind_args.hwaddr = mac;
 *       IDEMIP_NETIF_IO(netif_w)->bind_args.mtu = IDEMIP_ETH_MAX_PAYLOAD;
 *       Netif.bind(netif_w);
 *
 *       IDEMIP_NETIF_IO(netif_w)->addr4_args.index = 0u;
 *       IDEMIP_NETIF_IO(netif_w)->addr4_args.addr = 0xC0A80102u;
 *       IDEMIP_NETIF_IO(netif_w)->addr4_args.netmask = 0xFFFFFF00u;
 *       IDEMIP_NETIF_IO(netif_w)->addr4_args.gw = 0xC0A80101u;
 *       Netif.set_addr4(netif_w);
 *   }
 *
 *   void net_tick(embed_u32 now_ms)
 *   {
 *       // 1. drain receive: every frame the engine filled, dispatched and posted back
 *       for (;;)
 *       {
 *           Dma.rx_take(dma_w);
 *           if (IDEMIP_DMA_IO(dma_w)->status != IDEMIP_OK)
 *           {
 *               break;
 *           }
 *           embed_u8 desc = IDEMIP_DMA_IO(dma_w)->index;
 *           app_dispatch_one_frame(IDEMIP_DMA_IO(dma_w)->buf, IDEMIP_DMA_IO(dma_w)->len, desc, now_ms);
 *           IDEMIP_DMA_IO(dma_w)->desc_args.index = desc;
 *           Dma.rx_post(dma_w);
 *       }
 *
 *       // 2. run each service's timers, in dependency order: resolution before what waits on it,
 *       //    reassembly before the protocols that read a completed datagram
 *       IDEMIP_ARP_IO(arp_w)->now_ms = now_ms;
 *       while (ArpTable.tick(arp_w), IDEMIP_ARP_IO(arp_w)->status == IDEMIP_OK)
 *       {
 *           app_arp_report(arp_w);
 *       }
 *       IDEMIP_IP4_REASS_IO(reass_w)->now_ms = now_ms;
 *       while (Ip4Reass.tick(reass_w), IDEMIP_IP4_REASS_IO(reass_w)->status == IDEMIP_OK)
 *       {
 *       }
 *
 *       // 3. flush deferred transmit: what reported BUSY on an earlier tick, and the engine's
 *       //    finished transmit descriptors
 *       Dma.tx_reap(dma_w);
 *       app_flush_deferred(now_ms);
 *   }
 *
 * THE SAME PASS, WITH THE SCHEDULER
 * ---------------------------------
 * `net_tick` writes the three stages out longhand, which is what they are, and what
 * `app_dispatch_one_frame` stands for is one call to @ref DispatchNs::input. Neither has to be the
 * caller's: `src/core/dispatch.h` is that one frame in, one decision out, and `src/core/tick.h` is
 * the same three stages with the order ENFORCED rather than described. Tick holds the phase in its
 * own context, @ref TickNs::open puts it at DRAIN, and an entry called out of its phase reports
 * IDEMIP_ERR, so the services cannot silently run before the ring is drained. Each phase reports
 * OK per step and IDEMIP_BUSY when that phase is through, which is the same shape the loop above
 * already uses for ArpTable.tick:
 *
 *   void net_tick(embed_u32 now_ms)
 *   {
 *       IDEMIP_TICK_IO(tick_w)->open_args.now_ms = now_ms;
 *       IDEMIP_TICK_IO(tick_w)->open_args.rand = my_random_word;
 *       Tick.open(tick_w);
 *       while (Tick.drain(tick_w), IDEMIP_TICK_IO(tick_w)->status == IDEMIP_OK)
 *       {
 *       }
 *       while (Tick.service(tick_w), IDEMIP_TICK_IO(tick_w)->status == IDEMIP_OK)
 *       {
 *       }
 *       while (Tick.flush(tick_w), IDEMIP_TICK_IO(tick_w)->status == IDEMIP_OK)
 *       {
 *       }
 *   }
 *
 * Tick.bind takes the borrows it drives and Tick.if_bind takes one interface's rings, neighbor
 * machine and transmit buffer, both in step 2 above; Dispatch.bind takes the borrows the receive
 * path calls into and Dispatch.if_bind one interface's ring pair and its IEEE 802.1Q membership.
 * Tick's own bind takes the dispatch borrow, so the two are bound once and in that order. Both
 * borrows are unconditional terms of IDEMIP_SHARED_BORROW, so the footprint is the same either way
 * and hand-writing the loop saves nothing but the two bind calls.
 */

#ifndef IDEMIP_IDEMIP_H
#define IDEMIP_IDEMIP_H

#include "src/idemip_config.h" // the entry point: every count, every constant, every borrow
#include "src/idemip_owners.h" // the MMgr owner of each unit's borrow

// --- base ----------------------------------------------------------------------------------------
#include "endian/endian.h"        // the wire-integer accessors
#include "src/aes_cmac.h"         // FIPS 197 AES-128 as the CMAC of SP 800-38B
#include "src/checksum.h"         // RFC 1071
#include "src/common.h"           // the sizes and widths each standard fixes
#include "src/md5.h"              // RFC 1321 and the RFC 2104 HMAC, where an RFC names them
#include "src/permute.h"          // NIST SP 800-38G FF1 structure over SHA-256
#include "src/scale.h"            // a value times one number over another one
#include "src/sha1.h"             // FIPS 180-4 SHA-1 and RFC 2104 HMAC-SHA-1
#include "src/sha256.h"           // FIPS 180-4, the PRF of the keyed generators
#include "src/sha_engine.h"       // the table of a hash accelerator, which a build chooses
#include "src/shuffle.h"          // the random order of RFC 7844 sec 3.1
#include "src/time_determinism.h" // the padded call, which a build chooses

// --- cryptography --------------------------------------------------------------------------------
#include "src/aes_engine.h"        // the table of an AES accelerator, which a build chooses
#include "src/crypto/cipher/aes.h" // FIPS 197 AES-128 and AES-256, the forward cipher
#if IDEMIP_ENABLE_SHA512
#include "src/crypto/hash/sha512.h" // FIPS 180-4 SHA-512, SHA-384, SHA-512/224 and SHA-512/256
#endif
#if IDEMIP_ENABLE_MD4
#include "src/crypto/hash/md4.h" // RFC 1320 MD4, for the NT hash of NTLM
#endif
#if IDEMIP_ENABLE_SHA3
#include "src/crypto/hash/sha3.h" // FIPS 202 SHA-3 and SHAKE
#endif
#if IDEMIP_ENABLE_AES_CTR
#include "src/crypto/cipher/aes_ctr.h" // SP 800-38A counter mode over AES
#endif
#if IDEMIP_ENABLE_AES_GCM
#include "src/crypto/aead/aes_gcm.h" // SP 800-38D AES-GCM
#include "src/crypto/mac/ghash.h"    // SP 800-38D sec 6.4, the hash of GCM
#endif
#if IDEMIP_ENABLE_AES_CCM
#include "src/crypto/aead/aes_ccm.h" // SP 800-38C AES-CCM
#endif
#if IDEMIP_ENABLE_CHACHA20_POLY1305
#include "src/crypto/aead/chacha20_poly1305_ssh.h" // the packet cipher of OpenSSH
#include "src/crypto/cipher/chacha20.h"            // RFC 8439 ChaCha20
#include "src/crypto/mac/poly1305.h"               // RFC 8439 Poly1305
#endif
#if IDEMIP_ENABLE_HKDF
#include "src/crypto/kdf/hkdf.h" // RFC 5869 HKDF and the HKDF-Expand-Label of RFC 8446
#endif
#if IDEMIP_ENABLE_KDF_COUNTER
#include "src/crypto/kdf/kdf_counter.h" // SP 800-108 KDF in counter mode over HMAC-SHA-256
#endif
#if IDEMIP_ENABLE_ENTROPY_SOURCE
#include "src/crypto/random/entropy_source.h" // SP 800-90B entropy source with its health tests
#endif
#if IDEMIP_ENABLE_HMAC_DRBG
#include "src/crypto/random/hmac_drbg.h" // SP 800-90A HMAC_DRBG with SHA-512
#endif
#if IDEMIP_ENABLE_CHACHA20_RNG
#include "src/crypto/random/chacha20_rng.h" // Random octets from the key stream of ChaCha20
#endif
#if IDEMIP_ENABLE_X25519
#include "src/crypto/asymmetric/x25519.h" // RFC 7748 X25519
#endif
#if IDEMIP_ENABLE_ED25519
#include "src/crypto/asymmetric/ed25519.h" // RFC 8032 Ed25519
#endif
#if IDEMIP_ENABLE_DH_GROUP14
#include "src/crypto/asymmetric/dh_group14.h" // RFC 3526 Diffie-Hellman group 14
#endif
#if IDEMIP_ENABLE_RSA
#include "src/crypto/asymmetric/rsa.h" // RFC 8017 RSA signatures
#endif
#if IDEMIP_ENABLE_ECDSA_P256
#include "src/crypto/asymmetric/ecdsa_p256.h" // FIPS 186-5 ECDSA on the curve P-256
#endif
#if IDEMIP_ENABLE_ECDH_P256
#include "src/crypto/asymmetric/ecdh_p256.h" // RFC 5903 Diffie-Hellman on the curve P-256
#endif
#if IDEMIP_ENABLE_ML_KEM
#include "src/crypto/pqc/ml_kem.h" // FIPS 203 ML-KEM-768
#endif
#if IDEMIP_ENABLE_ML_DSA
#include "src/crypto/pqc/ml_dsa.h" // FIPS 204 ML-DSA signatures
#endif
#if IDEMIP_ENABLE_SLH_DSA
#include "src/crypto/pqc/slh_dsa.h" // FIPS 205 SLH-DSA signatures
#endif
#if IDEMIP_ENABLE_LMS
#include "src/crypto/pqc/lms.h" // RFC 8554 and RFC 9858 LMS and HSS verifier
#endif
#if IDEMIP_ENABLE_SNTRUP761
#include "src/crypto/pqc/sntrup761.h" // sntrup761 of Streamlined NTRU Prime
#endif

// --- link ----------------------------------------------------------------------------------------
#include "src/dns/resolver.h"      // RFC 1035, RFC 5452, RFC 8106
#include "src/ethernet/ethernet.h" // RFC 894 framing
#include "src/ethernet/mii.h"      // IEEE 802.3 Clause 22 management registers
#include "src/ethernet/phy.h"      // the driver contract and the claim/release frame path
#include "src/ethernet/vlan.h"     // IEEE 802.1Q C-Tag
#include "src/netif/dma.h"         // the descriptor rings and the pin count
#include "src/netif/dslite_if.h"   // RFC 6333 sec 5, RFC 2473
#include "src/netif/ip4_config.h"  // RFC 5227, RFC 2131, RFC 3927
#include "src/netif/ip6_config.h"  // RFC 9915
#include "src/netif/ip6_subnets.h" // RFC 7084 sec 4.3, RFC 9096
#include "src/netif/loopif.h"      // RFC 1122 sec 3.2.1.3, RFC 4291 sec 2.5.3
#include "src/netif/netif.h"       // the interface table
#include "src/netif/sixrd_if.h"    // RFC 5969, RFC 4213 sec 3

// --- core ----------------------------------------------------------------------------------------
#include "src/core/stats.h"    // RFC 4293, RFC 4022 and RFC 4113 counters
#include "src/core/timeouts.h" // the deadline list

// --- IPv4 ----------------------------------------------------------------------------------------
#include "src/acd/acd.h"                // RFC 5227
#include "src/arp/arp.h"                // RFC 826 packet format
#include "src/arp/arp_table.h"          // RFC 826 translation table and pending holds
#include "src/autoip/autoip.h"          // RFC 3927
#include "src/dhcp/dhcp4.h"             // RFC 2131
#include "src/icmp/icmp.h"              // RFC 792 message format
#include "src/icmp/icmp_ext.h"          // RFC 4884 multi-part messages, both versions
#include "src/icmp/icmp_in.h"           // RFC 792 message path, RFC 1122 sec 3.2.2
#include "src/icmp/icmp_probe.h"        // RFC 8335 ICMP Extended Echo, both versions
#include "src/icmp/irdp.h"              // RFC 1256 sec 3, the two messages of router discovery
#include "src/icmp/irdp_host.h"         // RFC 1256 sec 5, the default router list of an IPv4 host
#include "src/icmp/irdp_router.h"       // RFC 1256 sec 4, the Router Advertisements of an IPv4 router
#include "src/igmp/igmp.h"              // RFC 2236
#include "src/igmp/querier.h"           // RFC 9776 sec 6 and RFC 9777 sec 7, for a router
#include "src/ip/ip4_addr.h"            // RFC 1122 sec 3.2.1.3 address classification
#include "src/ip/ip4_forward.h"         // RFC 1812 sec 5.2.1.2
#include "src/ip/ip4_forward_options.h" // RFC 1812 sec 5.3.13
#include "src/ip/ip4_frag.h"            // RFC 791 sec 3.2 fragmentation
#include "src/ip/ip4_ident.h"           // RFC 6864 Identification
#include "src/ip/ip4_path.h"            // RFC 1122 sec 3.3.1 and sec 3.3.4.3
#include "src/ip/ip4_reass.h"           // RFC 791 sec 3.2, RFC 815 reassembly
#include "src/ip/ip4_route.h"           // RFC 1122 sec 3.3.1
#include "src/ip/ip4_security.h"        // RFC 1108 security options
#include "src/ip/ipv4.h"                // RFC 791 sec 3.1 internet header
#include "src/pmtu/pmtu4.h"             // RFC 1191

// --- IPv6 ----------------------------------------------------------------------------------------
#include "src/dhcp/dhcp6.h"      // RFC 9915
#include "src/ethernet/ethip6.h" // RFC 2464
#include "src/icmp/icmp6_in.h"   // RFC 4443 message path
#include "src/icmp/icmpv6.h"     // RFC 4443 message format
#include "src/ip/ecn.h"          // RFC 3168 sec 5.3 ECN of a reassembled packet
#include "src/ip/flow6.h"        // RFC 6437 sec 3 flow label
#include "src/ip/ip6_addr.h"     // RFC 4291 sec 2, RFC 4007
#include "src/ip/ip6_forward.h"  // RFC 8200 sec 3, RFC 4861 sec 8
#include "src/ip/ip6_frag.h"     // RFC 8200 sec 4.5 fragmentation
#include "src/ip/ip6_ident.h"    // RFC 7739 Identification
#include "src/ip/ip6_options.h"  // RFC 8504 sec 5.3 limits on options
#include "src/ip/ip6_packet.h"   // RFC 8200 sec 3, RFC 6437 sec 3
#include "src/ip/ip6_path.h"     // RFC 4861 sec 5.2, RFC 6724 sec 4
#include "src/ip/ip6_reass.h"    // RFC 8200 sec 4.5 reassembly
#include "src/ip/ip6_select.h"   // RFC 6724
#include "src/ip/ipv6.h"         // RFC 8200 sec 3 header
#include "src/ip/sixrd.h"        // RFC 5969 addresses of a 6rd domain
#include "src/mld/mld6.h"        // RFC 2710
#include "src/nd/dad.h"          // RFC 4862 sec 5.4
#include "src/nd/dnssl.h"        // RFC 8106 sec 5.2, sec 6.1
#include "src/nd/iid.h"          // RFC 7217, RFC 8981 sec 3.3.2
#include "src/nd/nat64.h"        // RFC 8781, RFC 7050, RFC 6052
#include "src/nd/nd6.h"          // RFC 4861 sec 5.1
#include "src/nd/ndp.h"          // RFC 4861, RFC 4862
#include "src/nd/pd_preferred.h" // RFC 9762
#include "src/nd/ra.h"           // RFC 4861 sec 6.2, RFC 9096
#include "src/nd/rdnss.h"        // RFC 8106
#include "src/nd/slaac.h"        // RFC 4862 sec 5.3, sec 5.5
#include "src/pmtu/pmtu6.h"      // RFC 8201

// --- transport -----------------------------------------------------------------------------------
#include "src/ip/pseudo.h"       // RFC 768, RFC 9293 sec 3.1 and RFC 8200 sec 8.1 pseudo-headers
#include "src/raw/raw_pcb.h"     // RFC 1122 sec 3.4 raw bindings
#include "src/tcp/tcp.h"         // RFC 9293 sec 3.1 header and sec 3.2 options
#include "src/tcp/tcp_ao.h"      // RFC 5925 and RFC 5926
#include "src/tcp/tcp_in.h"      // RFC 9293 sec 3.10.7 SEGMENT ARRIVES
#include "src/tcp/tcp_isn.h"     // RFC 6528
#include "src/tcp/tcp_out.h"     // RFC 9293 sec 3.7, sec 3.8
#include "src/tcp/tcp_pcb.h"     // RFC 9293 sec 3.3.1 Transmission Control Blocks
#include "src/udp/udp.h"         // RFC 768 header
#include "src/udp/udp_group.h"   // RFC 9776 sec 3.1, RFC 9777 sec 4.1
#include "src/udp/udp_options.h" // RFC 9868
#include "src/udp/udp_out.h"     // RFC 768, RFC 9868 sec 11.4
#include "src/udp/udp_pcb.h"     // RFC 768 bindings
#include "src/udp/udp_reass.h"   // RFC 9868 sec 11.4
#include "src/udp/udplite.h"     // RFC 3828

// --- services ------------------------------------------------------------------------------------
#include "src/dns/dns.h" // RFC 1035, RFC 5452

// --- scheduling ----------------------------------------------------------------------------------
// Last, because these two drive every unit above and are the only ones that decide what runs when.
#include "src/core/dispatch.h" // one frame in, one decision out
#include "src/core/forward.h"  // RFC 1812 sec 5.2.1, RFC 8200 sec 3
#include "src/core/output.h"   // a payload and a destination in, frames out
#include "src/core/tick.h"     // drain, service and flush, in that order
#include "src/ethernet/ethernet_defines.h"

#endif // IDEMIP_IDEMIP_H
