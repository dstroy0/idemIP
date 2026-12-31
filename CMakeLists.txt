# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

cmake_minimum_required(VERSION 3.25)
project(idemIP VERSION 0.4.2 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(FeatureTree)

# Instruments every translation unit for gcov. A coverage build measures which lines the suites
# reach, so it takes no optimizer: -O0 keeps one line to one branch, and the Release -Os and the LTO
# below would fold the namespace indirection the measurement is meant to see through.
option(IDEMIP_COVERAGE "Build instrumented for gcov, which reports which lines the suites reach" OFF)

if(IDEMIP_COVERAGE)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        message(FATAL_ERROR "IDEMIP_COVERAGE needs GCC or Clang: --coverage is theirs")
    endif()
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "" FORCE)
    add_compile_options(--coverage -O0)
    add_link_options(--coverage)
    # A plain static inline function. At -O0 GCC keeps one body of it for each unit, and gcov counts
    # the decisions of that body. With always_inline, gcov counts a copy at each call, and an arm of
    # a copy is unreachable where its caller tested the same input first.
    add_compile_definitions("EMBED_INLINE=static inline")
endif()

# A suite then runs the one case that the environment variable IDEMIP_CASE names. The traceability tools need it, to see
# what one case enters and which fault it finds. A coverage build has it.
option(IDEMIP_CASE_SELECT "Let IDEMIP_CASE name the one case of a suite that runs" OFF)
if(IDEMIP_COVERAGE)
    set(IDEMIP_CASE_SELECT ON)
endif()

# The time of each call of a public entry, by the monotonic clock. test/wcet/wcet.py runs the programs and reads the times.
# The stubs of the calls are for x86-64 and ELF. LTO has no symbols that the linker can wrap.
option(IDEMIP_WCET "Measure the time of each call of a public entry that a suite makes" OFF)
if(IDEMIP_WCET)
    if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64" OR WIN32 OR APPLE)
        message(FATAL_ERROR "IDEMIP_WCET needs x86-64 and ELF: the stubs of the calls are for them")
    endif()
    enable_language(ASM)
endif()

# The counters of the loops. tools/dev_env/wcet_count.py puts them into the src/ of a copy, and this gives them their unit.
option(IDEMIP_WCET_COUNT "Link the counters that tools/dev_env/wcet_count.py put into the loops of this copy" OFF)

# The faults of the values that go from one unit to another. tools/dev_env/coupling.py puts them into the src/ of a copy.
option(IDEMIP_COUPLING "Link the faults that tools/dev_env/coupling.py put on the values between the units of this copy" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# The namespace shape costs nothing once the compiler can see through a const function pointer,
# which it can at -Os, -O2 and with LTO. Release builds take all three.
option(IDEMIP_LTO "Link-time optimization, which is what folds the namespace indirection" ON)

if(IDEMIP_COVERAGE OR IDEMIP_WCET)
    set(IDEMIP_LTO OFF)
endif()

# --- capabilities ------------------------------------------------------------
# One option per capability, and the edges between them. CMake is the one source for the values: it
# selects the translation units below, passes each value as a definition the library and every
# consumer see, and test/ uses the same values to decide which suites exist.

set(IDEMIP_CAPABILITIES ETHERNET IPV4 IPV6 TCP UDP)

# The link layer is the root. Every other capability names the parent it sits on, and the refusal
# message is the one idemip_config.h stated, RFC citation and all.
add_root_option(IDEMIP_ENABLE_ETHERNET "Build the ETHERNET capability" ON)

add_child_option(IDEMIP_ENABLE_IPV4 "Build the IPV4 capability" ON
    "IDEMIP_ENABLE_IPV4 needs IDEMIP_ENABLE_ETHERNET: arp.h resolves to a 48-bit Ethernet address (RFC 826)"
    IDEMIP_ENABLE_ETHERNET)
add_child_option(IDEMIP_ENABLE_IPV6 "Build the IPV6 capability" ON
    "IDEMIP_ENABLE_IPV6 needs IDEMIP_ENABLE_ETHERNET: the link layer here is Ethernet II (RFC 2464)"
    IDEMIP_ENABLE_ETHERNET)
add_child_option(IDEMIP_ENABLE_TCP "Build the TCP capability" ON
    "IDEMIP_ENABLE_TCP needs IDEMIP_ENABLE_IPV4 or IDEMIP_ENABLE_IPV6: the checksum covers a pseudo-header"
    IDEMIP_ENABLE_IPV4 IDEMIP_ENABLE_IPV6)
add_child_option(IDEMIP_ENABLE_UDP "Build the UDP capability" ON
    "IDEMIP_ENABLE_UDP needs IDEMIP_ENABLE_IPV4 or IDEMIP_ENABLE_IPV6: the checksum covers a pseudo-header"
    IDEMIP_ENABLE_IPV4 IDEMIP_ENABLE_IPV6)

# The RFC features inside a capability. Each one is on, as its RFC asks, and a build can turn it off.
# The value goes to the library and every consumer as a definition, as a capability does, so a test
# case under #if sees the same value as the library.
option(IDEMIP_ENABLE_DNS_EDNS "RFC 6891 EDNS(0) in the stub resolver" ON)
option(IDEMIP_ENABLE_DNS_PTR "PTR questions of the stub resolver (RFC 3596 sec 2.5)" ON)
option(IDEMIP_ENABLE_ND6_RS_RETRANSMIT "RFC 7559 Router Solicitation retransmission" ON)
option(IDEMIP_ENABLE_DHCP4_CLIENT_ID "RFC 4361 and RFC 6842 DHCPv4 client identifier" ON)
option(IDEMIP_ENABLE_ND6_GRATUITOUS_NA "RFC 9131 unsolicited Neighbor Advertisements for a new global address" ON)
option(IDEMIP_ENABLE_ND6_UNREACHABLE "RFC 7048 UNREACHABLE state of the Neighbor Cache" ON)
option(IDEMIP_ENABLE_ND6_ENHANCED_DAD "RFC 7527 Enhanced Duplicate Address Detection" ON)
option(IDEMIP_ENABLE_ND6_SOURCE_ROUTER "RFC 8028 first-hop router selection by source address" ON)
option(IDEMIP_ENABLE_DHCP4_V6ONLY "RFC 8925 IPv6-Only Preferred option for DHCPv4" ON)
option(IDEMIP_ENABLE_TCP_PRR "RFC 9937 Proportional Rate Reduction" ON)
option(IDEMIP_ENABLE_IP4_IDENT "RFC 6864 Identification source for non-atomic IPv4 datagrams" ON)
option(IDEMIP_ENABLE_ICMP_MULTIPART "RFC 4884 length attribute and extension structure of ICMP error messages" ON)
option(IDEMIP_ENABLE_UDP_ZERO_CKSUM "RFC 6936 zero UDP checksum mode of a binding" ON)
option(IDEMIP_ENABLE_TCP_EFF_MSS "RFC 9293 sec 3.7.1 and RFC 6691 effective send MSS and MSS Option value" ON)
option(IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD "RFC 4429 Optimistic Duplicate Address Detection" ON)
option(IDEMIP_ENABLE_TCP_RACK "RFC 8985 RACK-TLP loss detection" ON)
option(IDEMIP_ENABLE_TCP_CUBIC "RFC 9438 CUBIC congestion control" ON)
option(IDEMIP_ENABLE_TCP_HYSTART "RFC 9406 HyStart++ in the first slow start" ON)
option(IDEMIP_ENABLE_TCP_FASTOPEN "RFC 7413 TCP Fast Open, which the application turns on" ON)
option(IDEMIP_ENABLE_DHCP4_RAPID_COMMIT "RFC 4039 Rapid Commit option for DHCPv4" ON)
option(IDEMIP_ENABLE_DHCP4_FQDN "RFC 4702 Client FQDN option for DHCPv4" ON)
option(IDEMIP_ENABLE_DHCP4_VENDOR_CLASS "RFC 2132 sec 9.13 vendor class identifier of the DHCPv4 client" ON)
option(IDEMIP_ENABLE_DHCP4_INFORM "RFC 2131 sec 3.4 DHCPINFORM of a static address" ON)
option(IDEMIP_ENABLE_ND6_RA_FLAGS "RFC 5175 Router Advertisement flags option" ON)
option(IDEMIP_ENABLE_DHCP4_FORCERENEW "RFC 3203 DHCPFORCERENEW with the RFC 6704 authentication" ON)
option(IDEMIP_ENABLE_DHCP6_RECONFIGURE "RFC 9915 sec 18.2.11 Reconfigure with the sec 20.4 authentication" ON)
option(IDEMIP_ENABLE_DHCP6_PD "RFC 8415 prefix delegation" ON)
option(IDEMIP_ENABLE_DHCP6_PD_EXCLUDE "RFC 6603 Prefix Exclude option" ON)
option(IDEMIP_ENABLE_DHCP_ANONYMITY "RFC 7844 anonymity profiles of the DHCP clients" ON)
option(IDEMIP_ENABLE_DNSSL "RFC 8106 sec 6.1 the DNS Search List of an interface" ON)
option(IDEMIP_ENABLE_NAT64 "RFC 8781 and RFC 7050 NAT64 prefixes, with the RFC 6052 addresses" ON)
option(IDEMIP_ENABLE_NAT64_DNS "RFC 7050 DNS query for the NAT64 prefixes, sent by a host itself" ON)
option(IDEMIP_ENABLE_ND6_TEMPORARY_RULES "RFC 8981 sec 3.7 temporary addresses on or off for one prefix" ON)
option(IDEMIP_ENABLE_ND6_ROUTER "RFC 4861 sec 6.2 Router Advertisements of a router" ON)
option(IDEMIP_ENABLE_ND6_LOAD_SHARING "RFC 4311 load sharing among equivalent routers" ON)
option(IDEMIP_ENABLE_IP6_IDENT "RFC 7739 Identification source for IPv6 fragments" ON)
option(IDEMIP_ENABLE_IP4_IDENT_PERMUTE "RFC 9416 unpredictable IPv4 Identifications" ON)
option(IDEMIP_ENABLE_TCP_TS_OFFSET "RFC 7323 per-connection timestamp offset" ON)
option(IDEMIP_ENABLE_TCP_AO "RFC 5925 TCP Authentication Option, with the algorithms of RFC 5926" ON)
option(IDEMIP_ENABLE_TCP_ICMP "RFC 9293 sec 3.9.2.2 ICMP errors of a TCP connection, with the tests of RFC 5927" ON)
option(IDEMIP_ENABLE_TCP_PERSIST "RFC 9293 sec 3.8.6.1 zero-window probes and the sec 3.8.6.2.1 override timeout" ON)
option(IDEMIP_ENABLE_TCP_RCV_SWS "RFC 9293 sec 3.8.6.2.2 silly window syndrome avoidance in the receiver" ON)
option(IDEMIP_ENABLE_TCP_URGENT "RFC 9293 sec 3.8.5 urgent mechanism of the sender" ON)
option(IDEMIP_ENABLE_STATS_HC "RFC 4293 sec 5 counters of 64 bits" ON)
option(IDEMIP_ENABLE_ICMP_MSG_STATS "RFC 4293 sec 5 ICMP messages by type" ON)
option(IDEMIP_ENABLE_ICMP_PROBE "RFC 8335 ICMP Extended Echo" ON)
option(IDEMIP_ENABLE_IP_OUTPUT "The IPv4 and IPv6 send path: route, source address, ARP or Neighbor Discovery, header and fragments (RFC 1122 sec 3.3.1, RFC 4861 sec 5.2)" ON)
option(IDEMIP_ENABLE_ICMP_ERRORS "ICMP errors for the datagrams that the receive path drops (RFC 1122 sec 3.2.2, RFC 4443 sec 3)" ON)
option(IDEMIP_ENABLE_IRDP_ROUTER "RFC 1256 ICMP Router Advertisements of an IPv4 router" ON)
option(IDEMIP_ENABLE_IRDP_HOST "RFC 1256 default router list of an IPv4 host" ON)
option(IDEMIP_ENABLE_UDP_OPTIONS "RFC 9868 transport options of UDP" ON)
option(IDEMIP_ENABLE_IP4_SOURCE_ROUTE "RFC 791 source route options, with the return routes of RFC 1122 and RFC 9293" ON)
option(IDEMIP_ENABLE_IP4_SECURITY "RFC 1108 security options of IPv4, with the label of each datagram and connection" ON)
option(IDEMIP_ENABLE_IP4_FORWARD_OPTIONS "RFC 1812 sec 5.3.13 options of a forwarded IPv4 datagram" ON)
option(IDEMIP_ENABLE_IP4_REVERSE_PATH "RFC 1812 sec 5.3.8 source address validation of a forwarded IPv4 datagram" ON)
option(IDEMIP_ENABLE_IP6_REVERSE_PATH "RFC 2827 source address validation of a forwarded IPv6 packet" ON)
option(IDEMIP_ENABLE_IP4_DEAD_GATEWAY "RFC 1122 sec 3.3.1.4 dead gateway detection" ON)
option(IDEMIP_ENABLE_IP4_SECONDARY "RFC 791 sec 3.2 more than one IPv4 address of an interface" ON)
option(IDEMIP_ENABLE_RA_UNICAST "RFC 7772 sec 5.1 unicast answers of a router to a Router Solicitation" ON)
option(IDEMIP_ENABLE_RA_SEARCH_LIST "RFC 8106 sec 5.2 the DNS Search List of a router" ON)
option(IDEMIP_ENABLE_DSLITE "RFC 6333 IPv4 of a site through the IPv6 network of its provider" ON)
option(IDEMIP_ENABLE_SIXRD "RFC 5969 IPv6 of a site through the IPv4 network of its provider" ON)
option(IDEMIP_ENABLE_IP6_OPTION_LIMITS "RFC 8504 sec 5.3 limits on the options of an IPv6 packet" ON)
option(IDEMIP_ENABLE_IP6_KNOWN_LOCAL "RFC 10076 sec 3.3 known-local unique local addresses" ON)
option(IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE "RFC 6724 sec 5 rule 7 choice of a temporary or a public source" ON)
option(IDEMIP_ENABLE_SSM "RFC 4604 host rules for source-specific multicast in IGMP and MLD" ON)
option(IDEMIP_ENABLE_NDP "RFC 4861 and RFC 4862, run by dispatch and the tick" ON)
option(IDEMIP_ENABLE_IP4_CONFIG "RFC 5227, RFC 2131 and RFC 3927, run by dispatch and the tick" ON)
option(IDEMIP_ENABLE_IP6_CONFIG "RFC 9915, run by dispatch and the tick" ON)
option(IDEMIP_ENABLE_IP6_SUBNETS "The subnets of the delegated prefixes (RFC 7084, RFC 9096)" ON)
option(IDEMIP_ENABLE_IP6_LOCAL_PREFIX "RFC 4193 sec 3.2 a unique local prefix that a router makes" ON)
option(IDEMIP_ENABLE_UDP_OUTPUT "The sender of user datagrams with the options and fragments of RFC 9868" ON)
option(IDEMIP_ENABLE_UDP_GROUPS "RFC 9776 sec 3.1, RFC 9777 sec 4.1 and RFC 4607 sec 4.2 groups of each UDP binding" ON)
option(IDEMIP_ENABLE_RESOLVER "The stub resolver of RFC 1035, run by dispatch and the tick" ON)
option(IDEMIP_ENABLE_FORWARD "RFC 1812 sec 5.2.1 and RFC 8200 sec 3 for a router, run by dispatch" ON)
option(IDEMIP_ENABLE_QUERIER "RFC 9776 sec 6 and RFC 9777 sec 7, the multicast router part of IGMP and MLD" ON)
option(IDEMIP_ENABLE_PD_PREFERRED "RFC 9762 P flag of a prefix, for DHCPv6 prefix delegation" ON)
option(IDEMIP_ENABLE_TCP_DSACK "RFC 2883 report of the data that came two times" ON)
add_child_option(IDEMIP_ENABLE_TCP_ACCECN "RFC 9768 Accurate ECN feedback in TCP" ON
    "IDEMIP_ENABLE_TCP_ACCECN needs IDEMIP_ENABLE_TCP_DSACK: RFC 9768 sec 3.1.1 asks for the report"
    IDEMIP_ENABLE_TCP_DSACK)
option(IDEMIP_ENABLE_TCP_PACING "RFC 9937 sec 6.4 pacing of the TCP segments" ON)
option(IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE "RFC 6191 new connection from TIME-WAIT, by its timestamp and sequence number" ON)
# The cryptography that no unit of the stack uses. Each one is off, and a program that uses it turns it on.
option(IDEMIP_CRYPTO_ALL "Turn each cryptography module on, unless the build gives its own value" OFF)
option(IDEMIP_ENABLE_SHA512 "FIPS 180-4 SHA-512, SHA-384, SHA-512/224 and SHA-512/256" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_MD4 "RFC 1320 MD4, for the NT hash of NTLM" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_SHA3 "FIPS 202 SHA-3 and SHAKE" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_AES_CTR "SP 800-38A counter mode over AES" ${IDEMIP_CRYPTO_ALL})
add_child_option(IDEMIP_ENABLE_AES_GCM "SP 800-38D AES-GCM" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_AES_GCM needs IDEMIP_ENABLE_AES_CTR: the mode encrypts its text with the counter mode"
    IDEMIP_ENABLE_AES_CTR)
add_child_option(IDEMIP_ENABLE_AES_CCM "SP 800-38C AES-CCM" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_AES_CCM needs IDEMIP_ENABLE_AES_CTR: the mode encrypts its text with the counter mode"
    IDEMIP_ENABLE_AES_CTR)
option(IDEMIP_ENABLE_CHACHA20_POLY1305 "RFC 8439 ChaCha20 and Poly1305, and the packet cipher of OpenSSH" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_HKDF "RFC 5869 HKDF and the HKDF-Expand-Label of RFC 8446" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_KDF_COUNTER "SP 800-108 KDF in counter mode over HMAC-SHA-256" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_ENTROPY_SOURCE "SP 800-90B entropy source with its health tests" ${IDEMIP_CRYPTO_ALL})
add_child_option(IDEMIP_ENABLE_HMAC_DRBG "SP 800-90A HMAC_DRBG with SHA-512" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_HMAC_DRBG needs IDEMIP_ENABLE_SHA512: the generator is an HMAC-SHA-512"
    IDEMIP_ENABLE_SHA512)
add_child_option(IDEMIP_ENABLE_HMAC_DRBG "SP 800-90A HMAC_DRBG with SHA-512" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_HMAC_DRBG needs IDEMIP_ENABLE_ENTROPY_SOURCE: a draw takes its seed from it"
    IDEMIP_ENABLE_ENTROPY_SOURCE)
add_child_option(IDEMIP_ENABLE_CHACHA20_RNG "Random octets from the key stream of ChaCha20" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_CHACHA20_RNG needs IDEMIP_ENABLE_CHACHA20_POLY1305: the octets are its key stream"
    IDEMIP_ENABLE_CHACHA20_POLY1305)
option(IDEMIP_ENABLE_X25519 "RFC 7748 X25519" ${IDEMIP_CRYPTO_ALL})
add_child_option(IDEMIP_ENABLE_ED25519 "RFC 8032 Ed25519" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_ED25519 needs IDEMIP_ENABLE_SHA512: the signature has three digests of it"
    IDEMIP_ENABLE_SHA512)
option(IDEMIP_ENABLE_DH_GROUP14 "RFC 3526 Diffie-Hellman group 14" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_RSA "RFC 8017 RSA signatures" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_ECDSA_P256 "FIPS 186-5 ECDSA on the curve P-256" ${IDEMIP_CRYPTO_ALL})
option(IDEMIP_ENABLE_ECDH_P256 "RFC 5903 Diffie-Hellman on the curve P-256" ${IDEMIP_CRYPTO_ALL})
add_child_option(IDEMIP_ENABLE_ML_KEM "FIPS 203 ML-KEM-768" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_ML_KEM needs IDEMIP_ENABLE_SHA3: each hash and each sample comes from it"
    IDEMIP_ENABLE_SHA3)
add_child_option(IDEMIP_ENABLE_ML_DSA "FIPS 204 ML-DSA signatures" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_ML_DSA needs IDEMIP_ENABLE_SHA3: each sample comes from it"
    IDEMIP_ENABLE_SHA3)
add_child_option(IDEMIP_ENABLE_ML_DSA "FIPS 204 ML-DSA signatures" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_ML_DSA needs IDEMIP_ENABLE_SHA512: HashML-DSA has its hashes"
    IDEMIP_ENABLE_SHA512)
add_child_option(IDEMIP_ENABLE_SLH_DSA "FIPS 205 SLH-DSA signatures" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_SLH_DSA needs IDEMIP_ENABLE_SHA3: half of its parameter sets have SHAKE256"
    IDEMIP_ENABLE_SHA3)
add_child_option(IDEMIP_ENABLE_SLH_DSA "FIPS 205 SLH-DSA signatures" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_SLH_DSA needs IDEMIP_ENABLE_SHA512: half of its parameter sets have SHA-2"
    IDEMIP_ENABLE_SHA512)
add_child_option(IDEMIP_ENABLE_TWIDDLE_CHECK "The proof of each twiddle constant of ML-KEM and ML-DSA at its use" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_TWIDDLE_CHECK needs IDEMIP_ENABLE_ML_KEM or IDEMIP_ENABLE_ML_DSA: the check is of their constants"
    IDEMIP_ENABLE_ML_KEM IDEMIP_ENABLE_ML_DSA)
add_child_option(IDEMIP_ENABLE_LMS "RFC 8554 and RFC 9858 LMS and HSS verifier" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_LMS needs IDEMIP_ENABLE_SHA3: SHAKE256 is one of its two hashes"
    IDEMIP_ENABLE_SHA3)
add_child_option(IDEMIP_ENABLE_SNTRUP761 "sntrup761 of Streamlined NTRU Prime" ${IDEMIP_CRYPTO_ALL}
    "IDEMIP_ENABLE_SNTRUP761 needs IDEMIP_ENABLE_SHA512: each hash of it is a SHA-512"
    IDEMIP_ENABLE_SHA512)
set(IDEMIP_CRYPTO SHA512 MD4 SHA3 AES_CTR AES_GCM AES_CCM CHACHA20_POLY1305 HKDF KDF_COUNTER ENTROPY_SOURCE HMAC_DRBG CHACHA20_RNG X25519 ED25519 DH_GROUP14 RSA ECDSA_P256 ECDH_P256 ML_KEM ML_DSA SLH_DSA LMS SNTRUP761 TWIDDLE_CHECK)
set(IDEMIP_FEATURES DNS_EDNS DNS_PTR ND6_RS_RETRANSMIT DHCP4_CLIENT_ID ND6_GRATUITOUS_NA ND6_UNREACHABLE ND6_ENHANCED_DAD
                    ND6_SOURCE_ROUTER DHCP4_V6ONLY TCP_PRR IP4_IDENT ICMP_MULTIPART UDP_ZERO_CKSUM
                    TCP_EFF_MSS ND6_OPTIMISTIC_DAD TCP_RACK TCP_CUBIC TCP_HYSTART TCP_FASTOPEN DHCP4_RAPID_COMMIT
                    DHCP4_FQDN DHCP4_VENDOR_CLASS DHCP4_INFORM ND6_RA_FLAGS DHCP4_FORCERENEW DHCP6_RECONFIGURE DHCP6_PD
                    DHCP6_PD_EXCLUDE DNSSL NAT64 NAT64_DNS ND6_TEMPORARY_RULES ND6_ROUTER
                    QUERIER ND6_LOAD_SHARING IP6_IDENT IP4_IDENT_PERMUTE TCP_TS_OFFSET TCP_AO TCP_ICMP
                    TCP_TIME_WAIT_REUSE TCP_PACING TCP_ACCECN TCP_DSACK TCP_PERSIST TCP_RCV_SWS TCP_URGENT STATS_HC ICMP_MSG_STATS ICMP_PROBE ICMP_ERRORS IP_OUTPUT IRDP_ROUTER IRDP_HOST UDP_OPTIONS IP4_SOURCE_ROUTE IP4_SECURITY
                    SIXRD DSLITE IP4_FORWARD_OPTIONS IP4_REVERSE_PATH IP6_REVERSE_PATH IP4_DEAD_GATEWAY IP4_SECONDARY IP4_CONFIG IP6_CONFIG IP6_SUBNETS IP6_LOCAL_PREFIX RESOLVER UDP_OUTPUT UDP_GROUPS RA_UNICAST RA_SEARCH_LIST IP6_OPTION_LIMITS IP6_KNOWN_LOCAL IP6_SOURCE_PREFERENCE SSM PD_PREFERRED NDP
                    FORWARD
                    DHCP_ANONYMITY)

# The block compression of the hashes. ON takes it from the table that the program defines, as
# src/sha_engine.h tells. The library then has no software rounds.
option(IDEMIP_SHA_ENGINE "Take the hash compression from an accelerator table of the program" OFF)

# The cipher of AES. ON takes it from the table that the program defines, as src/aes_engine.h tells. The
# library then has no software cipher.
option(IDEMIP_AES_ENGINE "Take the AES cipher from an accelerator table of the program" OFF)

# The product of two big numbers. ON takes it from the table that the program defines, as
# src/crypto/asymmetric/modn_engine.h tells. The library then has no software product.
option(IDEMIP_MODN_ENGINE "Take the product of big numbers from an accelerator table of the program" OFF)

# Determinism in the time domain: a padded call gives its result when its pad elapses, and the
# input does not set when. It is not a capability, because it parses no wire field. So it is not in
# the list above, and it is off unless a build asks for it. See src/time_determinism.h.
option(IDEMIP_ENABLE_TIME_DETERMINISM "Enable time determinism" OFF)

# The unit of the window in idemip_config.h, and whether a pad walks. COARSE states the window in
# milliseconds, and FINE and LITERAL state it in microseconds. COARSE and FINE walk a pad up on an
# overrun. LITERAL keeps the pad at its default. Every grade counts the pad in clock ticks.
set(IDEMIP_TIME_DETERMINISM_GRADE "FINE" CACHE STRING "The unit of the pad window, and whether a pad walks")
set_property(CACHE IDEMIP_TIME_DETERMINISM_GRADE PROPERTY STRINGS COARSE FINE LITERAL)

# The clock that a pad counts, which embed_clock.h selects. Each one that is set goes to every
# target as the embed_clock.h macro of the same field. embed_clock.h gives a build warning for each
# one that a build with time determinism leaves unset, and names the value that it took.
set(IDEMIP_CLOCK_HZ "" CACHE STRING "EMBED_CLOCK_HZ: ticks of the pad clock in one second")
set(IDEMIP_CLOCK_SOURCE "" CACHE STRING "EMBED_CLOCK_SOURCE: CALLER or OWN")
set_property(CACHE IDEMIP_CLOCK_SOURCE PROPERTY STRINGS "" CALLER OWN)
set(IDEMIP_CLOCK_CORE "" CACHE STRING "EMBED_CLOCK_CORE: the core of the pinned counter, with OWN")

# The benches, which are not tests: they measure and report and assert nothing, so ctest does not
# run them and a normal build does not carry them. They link the library rather than including its
# sources, so what they time is the translation unit this build produced under this build's flags.
option(IDEMIP_BENCH "Build the timing benches under test/bench" OFF)

# The fuzz harness, which is not a test either: it has no fixed input and nothing to pass. libFuzzer
# drives Dispatch.input over a mutated frame and what it reports is a crash, a sanitizer finding, or
# one of the invariants the harness reads back after every frame.
#
# The sanitizers reach the library and not only the harness, deliberately: the coverage feedback is
# what steers the mutations, and instrumenting only the harness would leave it steering on nothing.
# Link-time optimization is off for the same build, because the coverage counters it would fold are
# the ones being counted.
option(IDEMIP_FUZZ "Build the libFuzzer harness under test/fuzz" OFF)

if(IDEMIP_FUZZ)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "IDEMIP_FUZZ needs Clang: -fsanitize=fuzzer is clang's")
    endif()
    set(IDEMIP_LTO OFF CACHE BOOL "Link-time optimization, which is what folds the namespace indirection" FORCE)
    # -fno-sanitize-recover is what makes a finding stop the run: undefined behaviour is reported
    # and stepped over by default, and a fuzzer that steps over its own findings reports none.
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all
                        -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=fuzzer-no-link,address,undefined)
endif()

# The cryptography with its keys and messages marked as secret. MemorySanitizer stops test_constant_time at a branch or an
# address that a secret decides, and it stops each suite at a read of memory that nothing wrote. test/support/secret.h has
# the marks. The sanitizer needs each part of the program to have its instrumentation, so the options come before deps/.
option(IDEMIP_CONSTANT_TIME "Build with MemorySanitizer, which reports a branch or an address that a secret decides" OFF)

if(IDEMIP_CONSTANT_TIME)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR IDEMIP_FUZZ)
        message(FATAL_ERROR "IDEMIP_CONSTANT_TIME needs Clang and no IDEMIP_FUZZ: -fsanitize=memory is clang's")
    endif()
    set(IDEMIP_LTO OFF CACHE BOOL "Link-time optimization, which is what folds the namespace indirection" FORCE)
    # Clang also reports a value that a function takes or returns. That is no branch and no address, so it is off here.
    add_compile_options(-fsanitize=memory -fno-sanitize-memory-param-retval -fno-sanitize-recover=all
                        -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=memory)
endif()

# --- dependencies ------------------------------------------------------------
# embedded_types gives the vocabulary, and deps/ fetches it. MMgr gives the memory entries that src/
# calls by their own names, and the cells a program takes its borrows from. deps/ comes first, so
# MMgr uses the same embedded_types checkout.
#
# This block comes after the coverage, fuzz and constant-time options. Their compile options then reach MMgr too,
# because the mem entries are code that the sanitizers and the coverage counters must see.
add_subdirectory(deps)

# The machine word. Its uses come after the library, and the count of the locks below needs it here.
set(IDEMIP_WORD_BITS "32" CACHE STRING "The machine word idemIP builds at, in bits: 16, 32 or 64")
set_property(CACHE IDEMIP_WORD_BITS PROPERTY STRINGS 16 32 64)

# The locks of one MMgr ring. Each receive buffer has one, so this is IDEMIP_RX_DESCRIPTORS or more. The size of a ring
# follows it, so MMgr, idemIP and the program must have one value. The definition is of the directory and goes ahead of
# MMgr for that reason, and the library gives it to each target that links it.
if(IDEMIP_WORD_BITS STREQUAL "16")
    set(IDEMIP_RING_LOCULI_DEFAULT 32)
else()
    set(IDEMIP_RING_LOCULI_DEFAULT 64)
endif()
set(MMGR_RING_LOCULI ${IDEMIP_RING_LOCULI_DEFAULT} CACHE STRING "The locks of one MMgr ring, one for each receive buffer")
add_compile_definitions(MMGR_RING_LOCULI=${MMGR_RING_LOCULI})

# The MMgr checkout. The default is the deps/mmgr submodule. A project that carries idemIP beside its
# own MMgr gives that checkout here, and FETCHCONTENT_SOURCE_DIR_EMBEDDED_TYPES gives its embedded_types.
# The suites then run against the code that the project builds.
set(IDEMIP_MMGR_DIR "${CMAKE_CURRENT_SOURCE_DIR}/deps/mmgr" CACHE PATH "The MMgr checkout that idemIP builds against")
if(NOT EXISTS "${IDEMIP_MMGR_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "idemIP needs MMgr at IDEMIP_MMGR_DIR (${IDEMIP_MMGR_DIR}): git submodule update --init")
endif()
# The suites and benches of MMgr are for that repository. CMP0077 lets a normal variable here take
# precedence over the option() in MMgr. MMgr takes link-time optimization only where idemIP does,
# because a coverage or fuzz build turns it off for the whole program.
set(MMGR_BUILD_TESTS OFF)
set(MMGR_BUILD_BENCH OFF)
set(MMGR_LTO ${IDEMIP_LTO})
# MMgr's own sources take MMgr's warning policy, which MMGR_WERROR sets, and not the -Werror a build
# of idemIP puts in CMAKE_C_FLAGS. Inside deps/mmgr the flags drop -Werror, and every other
# directory keeps them as they came.
set(IDEMIP_C_FLAGS "${CMAKE_C_FLAGS}")
string(REGEX REPLACE "(^| )-Werror( |$)" " " CMAKE_C_FLAGS "${CMAKE_C_FLAGS}")
add_subdirectory("${IDEMIP_MMGR_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/deps/mmgr" EXCLUDE_FROM_ALL SYSTEM)
set(CMAKE_C_FLAGS "${IDEMIP_C_FLAGS}")
# The text entries of MMgr read whole aligned lanes, so a read can pass the end of a text and stay in its lane. The
# address sanitizer reports that read, so it does not go into those entries alone. The other entries of MMgr keep it.
if("${CMAKE_C_FLAGS}" MATCHES "-fsanitize=[^ ]*address")
    foreach(word host word16 word32)
        if(TARGET mmgr_cellularum_laboro_${word})
            target_compile_options(mmgr_cellularum_laboro_${word} PRIVATE -fno-sanitize=address)
        endif()
    endforeach()
endif()

# --- the translation units each capability is ---------------------------------
# One list per capability, and a file appears in exactly one of them. An option that is off leaves
# its files out of the target, so a disabled capability reaches the compiler as no file at all.

set(IDEMIP_SOURCES "")
# The base modules every build carries: the wire-integer accessors, the RFC 1071 checksum taken
# over them, the FIPS 180-4 digest the keyed generators take, the RFC 1321 digest an RFC names, the
# epoch, and the readings taken onto it. None of these sits behind a capability.
list(APPEND IDEMIP_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/common.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/checksum.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sha256.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/md5.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/sha1.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/cipher/aes.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/aes_cmac.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/permute.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/shuffle.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/ms.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/scale.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/clock.c")

feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_ETHERNET
    src/core/dispatch.c
    src/core/stats.c
    src/core/tick.c
    src/core/timeouts.c
    src/ethernet/ethernet.c
    src/ethernet/mii.c
    src/ethernet/phy.c
    src/ethernet/vlan.c
    src/netif/dma.c
    src/netif/loopif.c
    src/netif/netif.c)

feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_IPV4
    src/acd/acd.c
    src/arp/arp.c
    src/arp/arp_table.c
    src/autoip/autoip.c
    src/dhcp/dhcp4.c
    src/icmp/icmp.c
    src/icmp/icmp_in.c
    src/igmp/igmp.c
    src/ip/ipv4.c
    src/ip/ip4_addr.c
    src/ip/ip4_forward.c
    src/ip/ip4_frag.c
    src/ip/ip4_ident.c
    src/ip/ip4_path.c
    src/ip/ip4_reass.c
    src/ip/ip4_route.c
    src/ip/ip4_security.c
    src/ip/ip4_source_route.c
    src/ip/ip4_forward_options.c
    src/pmtu/pmtu4.c)

feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_IPV6
    src/dhcp/dhcp6.c
    src/ethernet/ethip6.c
    src/icmp/icmpv6.c
    src/icmp/icmp6_in.c
    src/ip/flow6.c
    src/ip/ipv6.c
    src/ip/ip6_addr.c
    src/ip/ip6_forward.c
    src/ip/ip6_frag.c
    src/ip/ip6_packet.c
    src/ip/ip6_path.c
    src/ip/ip6_reass.c
    src/ip/ip6_select.c
    src/mld/mld6.c
    src/nd/dad.c
    src/nd/iid.c
    src/nd/nd6.c
    src/nd/rdnss.c
    src/nd/slaac.c
    src/pmtu/pmtu6.c)

feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_TCP
    src/tcp/tcp.c
    src/tcp/tcp_ao.c
    src/tcp/tcp_in.c
    src/tcp/tcp_isn.c
    src/tcp/tcp_out.c
    src/tcp/tcp_pcb.c)

feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_UDP
    src/dns/dns.c
    src/udp/udp.c
    src/udp/udp_options.c
    src/udp/udp_pcb.c
    src/udp/udplite.c)

# UDP fragments are an option of RFC 9868.
if(IDEMIP_ENABLE_UDP AND IDEMIP_ENABLE_UDP_OPTIONS)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/udp/udp_reass.c")
endif()

# The groups of a binding give the record of an interface to igmp.c or to mld6.c.
if(IDEMIP_ENABLE_UDP AND IDEMIP_ENABLE_UDP_GROUPS AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/udp/udp_group.c")
endif()

# raw_pcb binds a protocol number on an IP layer, so either version carries it.
if(IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/raw/raw_pcb.c")
endif()

# The RFC 4884 structure serves the ICMP of either version, in an error message and in the request of RFC 8335.
if((IDEMIP_ENABLE_ICMP_MULTIPART OR IDEMIP_ENABLE_ICMP_PROBE) AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/icmp/icmp_ext.c")
endif()

if(IDEMIP_ENABLE_ICMP_PROBE AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/icmp/icmp_probe.c")
endif()

# The Router Advertisements that an IPv4 router sends.
if(IDEMIP_ENABLE_IRDP_ROUTER AND IDEMIP_ENABLE_IPV4)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/icmp/irdp_router.c")
endif()

# The default router list that a host learns from them.
if(IDEMIP_ENABLE_IRDP_HOST AND IDEMIP_ENABLE_IPV4)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/icmp/irdp_host.c")
endif()

# The send path of IPv4 and IPv6.
if(IDEMIP_ENABLE_IP_OUTPUT AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/core/output.c")
endif()

# The addresses of an IPv4 interface have their messages go through the send path.
if(IDEMIP_ENABLE_IP4_CONFIG AND IDEMIP_ENABLE_IP_OUTPUT AND IDEMIP_ENABLE_IPV4)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/netif/ip4_config.c")
endif()

# The sender of user datagrams gives them to the send path.
if(IDEMIP_ENABLE_UDP_OUTPUT AND IDEMIP_ENABLE_IP_OUTPUT AND IDEMIP_ENABLE_UDP AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/udp/udp_out.c")
endif()

# The resolver gives its questions to the send path.
if(IDEMIP_ENABLE_RESOLVER AND IDEMIP_ENABLE_IP_OUTPUT AND IDEMIP_ENABLE_UDP AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/dns/resolver.c")
endif()

# The DHCPv6 client of an interface gives its address to ndp, and its messages to the send path.
if(IDEMIP_ENABLE_IP6_CONFIG AND IDEMIP_ENABLE_IP_OUTPUT AND IDEMIP_ENABLE_IPV6 AND IDEMIP_ENABLE_UDP AND IDEMIP_ENABLE_NDP)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/netif/ip6_config.c")
    if(IDEMIP_ENABLE_IP6_SUBNETS AND IDEMIP_ENABLE_DHCP6_PD AND IDEMIP_ENABLE_ND6_ROUTER)
        list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/netif/ip6_subnets.c")
    endif()
endif()

# The forwarding path of a router gives each datagram to the send path.
if(IDEMIP_ENABLE_FORWARD AND IDEMIP_ENABLE_IP_OUTPUT AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/core/forward.c")
endif()

# The multicast router part of IGMP and MLD. Its queries go by the send path.
if(IDEMIP_ENABLE_QUERIER AND IDEMIP_ENABLE_FORWARD AND IDEMIP_ENABLE_IP_OUTPUT AND (IDEMIP_ENABLE_IPV4 OR IDEMIP_ENABLE_IPV6))
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/igmp/querier.c")
endif()

# The search list is the one of an IPv6 interface.
if(IDEMIP_ENABLE_DNSSL AND IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/nd/dnssl.c")
endif()

# The NAT64 prefixes are those of an IPv6 interface.
if(IDEMIP_ENABLE_NAT64 AND IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/nd/nat64.c")
endif()

# The prefixes with the P flag are those of an IPv6 interface.
if(IDEMIP_ENABLE_NDP AND IDEMIP_ENABLE_IPV6 AND IDEMIP_ENABLE_IP_OUTPUT)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/nd/ndp.c")
endif()
if(IDEMIP_ENABLE_PD_PREFERRED AND IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/nd/pd_preferred.c")
endif()

# The interface of the DS-Lite tunnel.
if(IDEMIP_ENABLE_DSLITE AND IDEMIP_ENABLE_IPV4 AND IDEMIP_ENABLE_IPV6 AND IDEMIP_ENABLE_IP_OUTPUT)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/netif/dslite_if.c")
endif()

# The addresses of a 6rd domain, and the interface of its tunnel.
if(IDEMIP_ENABLE_SIXRD AND IDEMIP_ENABLE_IPV4 AND IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/ip/sixrd.c")
    if(IDEMIP_ENABLE_IP_OUTPUT)
        list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/netif/sixrd_if.c")
    endif()
endif()

# The limits of a host on the options of an IPv6 packet.
if(IDEMIP_ENABLE_IP6_OPTION_LIMITS AND IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/ip/ip6_options.c")
endif()

# The Identification of an IPv6 packet that the source fragments.
if(IDEMIP_ENABLE_IP6_IDENT AND IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/ip/ip6_ident.c")
endif()

# The Router Advertisements that a router sends.
if(IDEMIP_ENABLE_ND6_ROUTER AND IDEMIP_ENABLE_IPV6)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/nd/ra.c")
endif()

# The pseudo-header every transport checksum covers: the version branch once, and one arm per
# version. A transport holds the version at run time, so the arm a build left out is still called
# and answers false.
list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/ip/pseudo.c")
feature_source_swap(IDEMIP_SOURCES IDEMIP_ENABLE_IPV4 src/ip/pseudo_v4.c src/ip/pseudo_v4_off.c)
feature_source_swap(IDEMIP_SOURCES IDEMIP_ENABLE_IPV6 src/ip/pseudo_v6.c src/ip/pseudo_v6_off.c)

# The cryptography.
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_SHA512 src/crypto/hash/sha512.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_MD4 src/crypto/hash/md4.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_SHA3 src/crypto/hash/sha3.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_AES_CTR src/crypto/cipher/aes_ctr.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_AES_GCM src/crypto/aead/aes_gcm.c src/crypto/mac/ghash.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_AES_CCM src/crypto/aead/aes_ccm.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_CHACHA20_POLY1305 src/crypto/aead/chacha20_poly1305_ssh.c
                src/crypto/cipher/chacha20.c src/crypto/mac/poly1305.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_HKDF src/crypto/kdf/hkdf.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_KDF_COUNTER src/crypto/kdf/kdf_counter.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_ENTROPY_SOURCE src/crypto/random/entropy_source.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_HMAC_DRBG src/crypto/random/hmac_drbg.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_CHACHA20_RNG src/crypto/random/chacha20_rng.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_X25519 src/crypto/asymmetric/x25519.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_ED25519 src/crypto/asymmetric/ed25519.c)
if(IDEMIP_ENABLE_X25519 OR IDEMIP_ENABLE_ED25519)
    list(APPEND IDEMIP_SOURCES src/crypto/asymmetric/fe25519.c)
endif()
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_DH_GROUP14 src/crypto/asymmetric/dh_group14.c)
if(IDEMIP_ENABLE_DH_GROUP14 OR IDEMIP_ENABLE_RSA OR IDEMIP_ENABLE_ECDSA_P256 OR IDEMIP_ENABLE_ECDH_P256)
    list(APPEND IDEMIP_SOURCES src/crypto/asymmetric/modn.c)
endif()
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_RSA src/crypto/asymmetric/rsa.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_ECDSA_P256 src/crypto/asymmetric/ecdsa_p256.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_ECDH_P256 src/crypto/asymmetric/ecdh_p256.c)
if(IDEMIP_ENABLE_ECDSA_P256 OR IDEMIP_ENABLE_ECDH_P256)
    list(APPEND IDEMIP_SOURCES src/crypto/asymmetric/p256.c)
endif()
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_ML_KEM src/crypto/pqc/ml_kem.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_ML_DSA src/crypto/pqc/ml_dsa.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_SLH_DSA src/crypto/pqc/slh_dsa.c)
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_LMS src/crypto/pqc/lms.c)
if(IDEMIP_ENABLE_ML_DSA OR IDEMIP_ENABLE_SLH_DSA)
    list(APPEND IDEMIP_SOURCES src/crypto/pqc/prehash.c)
endif()
feature_sources(IDEMIP_SOURCES IDEMIP_ENABLE_SNTRUP761 src/crypto/pqc/sntrup761.c)

# The padded call. A feature, so CMake decides whether the library has it. The grade is a macro of
# the one translation unit. IDEMIP_TIME_DETERMINISM_GRADE is checked against the three names below.
if(IDEMIP_ENABLE_TIME_DETERMINISM)
    list(APPEND IDEMIP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/time_determinism.c")
endif()

# --- the library -------------------------------------------------------------

add_library(idemip STATIC ${IDEMIP_SOURCES})

# The tree includes itself as "src/...", so the repo root is the one include path.
target_include_directories(idemip PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")

if(IDEMIP_WCET_COUNT)
    target_sources(idemip PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/test/wcet/wcet_turns.c")
    set_property(SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/test/wcet/wcet_turns.c" PROPERTY COMPILE_DEFINITIONS _POSIX_C_SOURCE=200809L)
    set_property(SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/test/wcet/wcet_turns.c" PROPERTY
                 INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/test")
endif()

if(IDEMIP_COUPLING)
    target_sources(idemip PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/test/coupling/coupling_fault.c")
    set_property(SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/test/coupling/coupling_fault.c" PROPERTY COMPILE_DEFINITIONS _POSIX_C_SOURCE=200809L)
    set_property(SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/test/coupling/coupling_fault.c" PROPERTY
                 INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/test")
endif()

# idemIP takes every machine word whose width is a power of two, as MMgr and embedded_types do: 16, 32
# or 64 bits. IDEMIP_WORD_BITS picks the word for the whole build, and the build links the MMgr
# aggregate built at that word. The default is 32 bits, the word of the ESP32 that idemIP is for.
#
# PUBLIC on all three, because a suite compiles src/idemip_config.h too. The include paths and the
# word must get to the suite as well as to the library.
target_compile_definitions(idemip PUBLIC MMGR_RING_LOCULI=${MMGR_RING_LOCULI})
if(IDEMIP_WORD_BITS STREQUAL "16")
    target_compile_definitions(idemip PUBLIC EMBED_WORD_BITS=16)
    target_link_libraries(idemip PUBLIC embedded_types::embedded_types mmgr_word16)
elseif(IDEMIP_WORD_BITS STREQUAL "32")
    target_compile_definitions(idemip PUBLIC EMBED_WORD_BITS=32)
    target_link_libraries(idemip PUBLIC embedded_types::embedded_types mmgr_word32)
elseif(IDEMIP_WORD_BITS STREQUAL "64")
    # mmgr_host is MMgr's aggregate at the word this host's pointer width gives, which embed_types.h
    # derives. So a 64-bit word needs a host with 64-bit pointers.
    if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "IDEMIP_WORD_BITS=64 needs a host with 64-bit pointers")
    endif()
    target_link_libraries(idemip PUBLIC embedded_types::embedded_types mmgr_host)
else()
    message(FATAL_ERROR "IDEMIP_WORD_BITS is '${IDEMIP_WORD_BITS}': it must be 16, 32 or 64")
endif()
message(STATUS "idemIP: a ${IDEMIP_WORD_BITS}-bit machine word")

foreach(cap ${IDEMIP_CAPABILITIES} ${IDEMIP_FEATURES} ${IDEMIP_CRYPTO})
    if(IDEMIP_ENABLE_${cap})
        target_compile_definitions(idemip PUBLIC IDEMIP_ENABLE_${cap}=1)
    else()
        target_compile_definitions(idemip PUBLIC IDEMIP_ENABLE_${cap}=0)
    endif()
endforeach()

if(IDEMIP_SHA_ENGINE)
    target_compile_definitions(idemip PUBLIC IDEMIP_SHA_ENGINE=1)
else()
    target_compile_definitions(idemip PUBLIC IDEMIP_SHA_ENGINE=0)
endif()

if(IDEMIP_AES_ENGINE)
    target_compile_definitions(idemip PUBLIC IDEMIP_AES_ENGINE=1)
else()
    target_compile_definitions(idemip PUBLIC IDEMIP_AES_ENGINE=0)
endif()

if(IDEMIP_MODN_ENGINE)
    target_compile_definitions(idemip PUBLIC IDEMIP_MODN_ENGINE=1)
else()
    target_compile_definitions(idemip PUBLIC IDEMIP_MODN_ENGINE=0)
endif()

if(IDEMIP_ENABLE_TIME_DETERMINISM)
    target_compile_definitions(idemip PUBLIC IDEMIP_ENABLE_TIME_DETERMINISM=1)
else()
    target_compile_definitions(idemip PUBLIC IDEMIP_ENABLE_TIME_DETERMINISM=0)
endif()

# COARSE is 1, FINE is 2, LITERAL is 3, and time_determinism.h names them. The value is the number
# and not the word, so the header needs no string comparison in the preprocessor.
set(IDEMIP_TIME_DETERMINISM_GRADES COARSE FINE LITERAL)
if(NOT IDEMIP_TIME_DETERMINISM_GRADE IN_LIST IDEMIP_TIME_DETERMINISM_GRADES)
    message(FATAL_ERROR
        "IDEMIP_TIME_DETERMINISM_GRADE is '${IDEMIP_TIME_DETERMINISM_GRADE}': it must be one of "
        "${IDEMIP_TIME_DETERMINISM_GRADES}")
endif()
list(FIND IDEMIP_TIME_DETERMINISM_GRADES "${IDEMIP_TIME_DETERMINISM_GRADE}" IDEMIP_GRADE_INDEX)
math(EXPR IDEMIP_GRADE_VALUE "${IDEMIP_GRADE_INDEX} + 1")
target_compile_definitions(idemip PUBLIC IDEMIP_TIME_DETERMINISM_GRADE=${IDEMIP_GRADE_VALUE})

if(NOT IDEMIP_CLOCK_HZ STREQUAL "")
    target_compile_definitions(idemip PUBLIC EMBED_CLOCK_HZ=${IDEMIP_CLOCK_HZ}u)
endif()
if(NOT IDEMIP_CLOCK_SOURCE STREQUAL "")
    if(NOT IDEMIP_CLOCK_SOURCE MATCHES "^(CALLER|OWN)$")
        message(FATAL_ERROR "IDEMIP_CLOCK_SOURCE is '${IDEMIP_CLOCK_SOURCE}': it must be CALLER or OWN")
    endif()
    target_compile_definitions(idemip PUBLIC EMBED_CLOCK_SOURCE=EMBED_CLOCK_${IDEMIP_CLOCK_SOURCE})
endif()
if(NOT IDEMIP_CLOCK_CORE STREQUAL "")
    target_compile_definitions(idemip PUBLIC EMBED_CLOCK_CORE=${IDEMIP_CLOCK_CORE}u)
endif()

list(LENGTH IDEMIP_SOURCES IDEMIP_SOURCE_COUNT)
message(STATUS "idemIP: ${IDEMIP_SOURCE_COUNT} translation units")

# The warning set, on an INTERFACE target so it reaches the test suites too. Attached PRIVATE to
# the library it never compiled most of the tree: no .c in src/ includes tcp.h or ipv6.h or
# udp.h, so those headers were built only by a test TU, which had no warning flags at all.
add_library(idemip_warnings INTERFACE)
target_compile_options(idemip_warnings INTERFACE
    $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic;-Wshadow;-Wconversion;-Wsign-conversion;-Wcast-align;-Wundef>
)

target_compile_options(idemip PRIVATE
    $<$<C_COMPILER_ID:GNU,Clang>:-Wstrict-prototypes;-Wmissing-prototypes>
)
# With this, no warning of src/ passes. It has no exemption, and the flags of a suite do not lower it.
option(IDEMIP_WERROR "Each warning of the library is an error" OFF)
if(IDEMIP_WERROR)
    target_compile_options(idemip PRIVATE
        $<$<C_COMPILER_ID:GNU,Clang>:-Werror;-Werror=unused-function;-Werror=unused-variable>)
endif()
# Each build of the library is at -O2, as each module of MMgr is. At -Os and at -O0, clang writes the zero fill of an
# EMBED_CALL literal as a call to memset. A coverage build measures lines, so it takes its own level.
if(NOT IDEMIP_COVERAGE)
    target_compile_options(idemip PRIVATE $<$<C_COMPILER_ID:GNU,Clang>:-O2>)
endif()
target_link_libraries(idemip PRIVATE idemip_warnings)

if(IDEMIP_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT IDEMIP_IPO_OK OUTPUT IDEMIP_IPO_WHY)
    if(IDEMIP_IPO_OK)
        set_property(TARGET idemip PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
    else()
        message(STATUS "idemIP: LTO unavailable, ${IDEMIP_IPO_WHY}")
    endif()
endif()

# --- the program around idemIP on this host -----------------------------------
# The sizes tool, a suite, a bench and the fuzz harness are each a program on this host. A program
# defines the three hooks locus_carcerum's turnstiles wait, wake and read the clock through:
# embed_word_wait, embed_word_wake and embed_clock_ns. It defines embed_thread_place too where the
# build sets MMGR_CARCER_REGIONS above 0. idemip_host_hooks holds the host definitions
# MMgr's own suites link, from test/support/host_wait.c of IDEMIP_MMGR_DIR, compiled at idemIP's word. That
# file sets the GNU feature set itself, ahead of its first include.
#
# A suite, a bench and the fuzz harness also take their borrows as cells. idemip_test_program holds
# their memory: support/borrows.c, with the pool, the LocusCarcerum site over it and the owner table.
add_library(idemip_host_hooks OBJECT "${IDEMIP_MMGR_DIR}/test/support/host_wait.c")
target_link_libraries(idemip_host_hooks PUBLIC idemip)
if(WIN32)
    # WaitOnAddress and WakeByAddressAll are in the synchronization library.
    target_link_libraries(idemip_host_hooks PUBLIC synchronization)
else()
    # test/support/idemip_os.h takes the calls of POSIX, which -std=c11 hides without this name. host_wait.c does not
    # get it, because that file sets a feature set of its own.
    target_compile_definitions(idemip_host_hooks INTERFACE _POSIX_C_SOURCE=200809L)
endif()

add_library(idemip_test_program OBJECT "${CMAKE_CURRENT_SOURCE_DIR}/test/support/borrows.c")
target_include_directories(idemip_test_program PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/test")
target_link_libraries(idemip_test_program PUBLIC idemip)

# --- tools -------------------------------------------------------------------
# The footprint is the compiler's arithmetic over idemip_config.h, not a figure kept by hand.

add_executable(idemip_sizes "${CMAKE_CURRENT_SOURCE_DIR}/tools/idemip_sizes.c")
target_link_libraries(idemip_sizes PRIVATE idemip idemip_warnings idemip_host_hooks)

# --- benches -----------------------------------------------------------------
# Measurement, not test: nothing here asserts, so ctest never sees these and BUILD_TESTING does not
# gate them. They link idemip, so the entries they time are the ones this build compiled, with this
# build's optimisation and LTO settings, rather than a copy recompiled beside them.

if(IDEMIP_BENCH)
    foreach(b bench_words bench_entries)
        add_executable(${b} "${CMAKE_CURRENT_SOURCE_DIR}/test/bench/${b}.c")
        # The benches take the suites' support headers, by the path a suite writes them.
        target_include_directories(${b} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/test")
        target_link_libraries(${b} PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
        # The bench takes the library's own optimisation, so the two sides of a comparison are
        # compiled the same way. A bench built at a different level than the code it links measures
        # the difference between the two builds and calls it a result.
        target_compile_options(${b} PRIVATE
            $<$<AND:$<C_COMPILER_ID:GNU,Clang>,$<CONFIG:Release>>:-O2>)
        if(b STREQUAL "bench_words")
            # bench_words models a machine whose word is 16, 32 or 64 bits wide, so the compiler must
            # not widen past the word the row names. This host does sixteen octets at a time given the
            # chance, and then every row reads the same and none of them is about a word. As a
            # `#pragma GCC optimize` inside the file this was unreliable - it can reset the rest of the
            # optimisation level with it - so it is a flag on the one target that wants it.
            target_compile_options(${b} PRIVATE
                $<$<C_COMPILER_ID:GNU,Clang>:-fno-tree-vectorize>)
        endif()
        if(IDEMIP_LTO AND IDEMIP_IPO_OK)
            set_property(TARGET ${b} PROPERTY INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
        endif()
    endforeach()
endif()

# --- the fuzz harness ---------------------------------------------------------
# One target over one entry. fuzz_dispatch.c includes src/idemip.h, so building it is also the only
# compile the front door gets: nothing in the library includes it, and an application is the only
# other thing that would.

if(IDEMIP_FUZZ)
    # fuzz_dispatch has the walk over a frame. fuzz_message has the parsers that take a whole message.
    foreach(harness fuzz_dispatch fuzz_message)
        add_executable(${harness} "${CMAKE_CURRENT_SOURCE_DIR}/test/fuzz/${harness}.c")
        # The harness takes the suites' support headers, by the path a suite writes them.
        target_include_directories(${harness} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/test")
        target_link_libraries(${harness} PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
        target_compile_options(${harness} PRIVATE -fsanitize=fuzzer)
        target_link_options(${harness} PRIVATE -fsanitize=fuzzer)
    endforeach()
endif()

# --- examples -----------------------------------------------------------------
# An example is an application, so it links idemip through the same front door a consumer uses and
# takes the warning set the library takes. The tree is optional because it is not here yet: the
# guard keeps a configure step working in a checkout without it, and picks it up on the first
# configure after one lands. tools/build.py examples drives this option.

option(IDEMIP_EXAMPLES "Build the examples/ tree" OFF)

if(IDEMIP_EXAMPLES)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/examples/CMakeLists.txt")
        add_subdirectory(examples)
    else()
        message(STATUS "IDEMIP_EXAMPLES is ON, but examples/CMakeLists.txt is not in this tree")
    endif()
endif()

# --- tests -------------------------------------------------------------------

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(test)
endif()
