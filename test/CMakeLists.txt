# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# One CTest target per suite. A suite is a directory holding exactly one .c with file-scope
# `void test_<name>(void)` cases; harness.py turns that into unity_runner.c through Unity's own
# generator, and refuses a suite whose cases the generator would walk past.

include(FetchContent)

FetchContent_Declare(
    unity
    GIT_REPOSITORY https://github.com/ThrowTheSwitch/Unity.git
    GIT_TAG        v2.6.1
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(unity)

set(IDEMIP_UNITY_RB "${unity_SOURCE_DIR}/auto/generate_test_runner.rb")

find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(IDEMIP_HARNESS "${CMAKE_CURRENT_SOURCE_DIR}/harness.py")

# The build that measures the time of each call. wrap.py reads the entries of the library, and writes one stub for each and
# the options that send the calls to them. The linker reads the options from a file.
if(IDEMIP_WCET)
    set(IDEMIP_WCET_DIR "${CMAKE_BINARY_DIR}/wcet")
    add_custom_command(
        OUTPUT "${IDEMIP_WCET_DIR}/stubs.S" "${IDEMIP_WCET_DIR}/wrap.args" "${IDEMIP_WCET_DIR}/names.txt"
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/wcet/wrap.py" "${CMAKE_NM}" $<TARGET_FILE:idemip>
                "${CMAKE_SOURCE_DIR}/src" "${IDEMIP_WCET_DIR}"
        DEPENDS idemip "${CMAKE_CURRENT_SOURCE_DIR}/wcet/wrap.py"
        COMMENT "idemIP: writing a stub for each entry"
        VERBATIM
    )
    foreach(kind IN ITEMS suite program)
        add_library(idemip_wcet_${kind} OBJECT "${CMAKE_CURRENT_SOURCE_DIR}/wcet/wcet_hook.c" "${IDEMIP_WCET_DIR}/stubs.S")
        target_include_directories(idemip_wcet_${kind} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${unity_SOURCE_DIR}/src")
        target_link_libraries(idemip_wcet_${kind} PRIVATE idemip idemip_warnings)
        target_compile_definitions(idemip_wcet_${kind} PRIVATE _POSIX_C_SOURCE=200809L)
    endforeach()
    target_compile_definitions(idemip_wcet_suite PRIVATE IDEMIP_WCET_UNITY=1)
    # The time of one chunk of each stream. Its calls go to no stub, because the clock of a stub is as long as a short chunk.
    if(IDEMIP_CRYPTO_ALL)
        add_executable(wcet_chunks "${CMAKE_CURRENT_SOURCE_DIR}/wcet/chunks.c")
        target_include_directories(wcet_chunks PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
        target_link_libraries(wcet_chunks PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
        set_target_properties(wcet_chunks PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
    endif()
endif()
# The turns of the span functions of MMgr, over each size. wcet_count.py writes wcet_spans.h into build/ of the copy.
if(IDEMIP_WCET_COUNT)
    add_executable(wcet_spans "${CMAKE_CURRENT_SOURCE_DIR}/wcet/spans.c")
    target_include_directories(wcet_spans PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}/build")
    target_link_libraries(wcet_spans PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
    set_target_properties(wcet_spans PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
endif()
function(idemip_time_the_calls target kind)
    if(IDEMIP_WCET)
        target_sources(${target} PRIVATE $<TARGET_OBJECTS:idemip_wcet_${kind}>)
        target_link_options(${target} PRIVATE "LINKER:@${IDEMIP_WCET_DIR}/wrap.args")
        set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS "${IDEMIP_WCET_DIR}/wrap.args")
    endif()
endfunction()

# test/ is exempt from the src/ style rules, so a suite reads as plain host C.
file(GLOB_RECURSE IDEMIP_SUITE_SOURCES CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/unit/*/test_*/test_*.c"
     "${CMAKE_CURRENT_SOURCE_DIR}/integration/test_*/test_*.c")

if(NOT IDEMIP_SUITE_SOURCES)
    message(WARNING "idemIP: no test suites found under test/unit or test/integration")
endif()

# Which capabilities each suite needs, as a list. A suite missing any of them is not built, because
# the capability names no translation unit in the library and the suite would fail to link. It is
# SKIPPED LOUDLY: silently dropping it would leave a passing run that tested less than it looks like.
#
# The list is what a suite that joins capabilities needs: core/dispatch walks a frame to an IPv4 or
# IPv6 header and on to a TCP or UDP binding, so its suite needs all four. It is not what every case
# in it needs. Unity's runner generator reads the case names out of the source text and does not see
# a preprocessor conditional, but harness.py does, and it copies each one onto the two lines the
# runner names the case on - so a capability can take a single case out of a suite that is still
# built, and the case leaves the runner with the definition rather than being called without one.
set(IDEMIP_SUITE_CAP_test_ethernet ETHERNET)
set(IDEMIP_SUITE_CAP_test_mii      ETHERNET)
set(IDEMIP_SUITE_CAP_test_phy      ETHERNET)
set(IDEMIP_SUITE_CAP_test_netif    ETHERNET IPV6)
set(IDEMIP_SUITE_CAP_test_loopif   ETHERNET IPV6)
set(IDEMIP_SUITE_CAP_test_dma      ETHERNET)
set(IDEMIP_SUITE_CAP_test_vlan     ETHERNET)
# ethip6.h opens under IPV6: RFC 2464 derives IPv6 addresses, and IPV6 already requires ETHERNET.
set(IDEMIP_SUITE_CAP_test_ethip6   IPV6)
set(IDEMIP_SUITE_CAP_test_arp      IPV4)
set(IDEMIP_SUITE_CAP_test_arp_table IPV4)
set(IDEMIP_SUITE_CAP_test_ip4_route IPV4)
set(IDEMIP_SUITE_CAP_test_ip4_gateway IPV4 IP4_DEAD_GATEWAY)
set(IDEMIP_SUITE_CAP_test_ip4_link IPV4)
set(IDEMIP_SUITE_CAP_test_ip4_forward IPV4)
set(IDEMIP_SUITE_CAP_test_ip4_forward_options IPV4 IP4_FORWARD_OPTIONS)
set(IDEMIP_SUITE_CAP_test_ip4_reass IPV4)
set(IDEMIP_SUITE_CAP_test_ip4_security IPV4 IP4_SECURITY)
set(IDEMIP_SUITE_CAP_test_ip4_frag IPV4)
set(IDEMIP_SUITE_CAP_test_ip4_ident IPV4 IP4_IDENT)
set(IDEMIP_SUITE_CAP_test_ip4_addr IPV4)
set(IDEMIP_SUITE_CAP_test_ip4_path IPV4)
set(IDEMIP_SUITE_CAP_test_ipv4     IPV4)
set(IDEMIP_SUITE_CAP_test_icmp     IPV4)
set(IDEMIP_SUITE_CAP_test_icmp_in  IPV4)
# icmp_ext.h opens under IPV4 or IPV6, and the suite runs where IPV4 holds.
set(IDEMIP_SUITE_CAP_test_icmp_ext IPV4 ICMP_MULTIPART)
set(IDEMIP_SUITE_CAP_test_icmp_probe IPV4 IPV6 ICMP_PROBE)
set(IDEMIP_SUITE_CAP_test_irdp_router IPV4 IRDP_ROUTER)
set(IDEMIP_SUITE_CAP_test_irdp_host IPV4 IRDP_HOST)
set(IDEMIP_SUITE_CAP_test_acd      IPV4)
set(IDEMIP_SUITE_CAP_test_autoip   IPV4)
set(IDEMIP_SUITE_CAP_test_igmp     IPV4)
set(IDEMIP_SUITE_CAP_test_pmtu4    IPV4)
set(IDEMIP_SUITE_CAP_test_pmtu6    IPV6)
set(IDEMIP_SUITE_CAP_test_ipv6     IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_options IPV6 IP6_OPTION_LIMITS)
set(IDEMIP_SUITE_CAP_test_sixrd IPV4 IPV6 SIXRD)
set(IDEMIP_SUITE_CAP_test_ip6_ident IPV6 IP6_IDENT)
set(IDEMIP_SUITE_CAP_test_flow6    IPV6)
set(IDEMIP_SUITE_CAP_test_icmpv6   IPV6)
set(IDEMIP_SUITE_CAP_test_icmp6_in IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_addr IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_select IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_packet IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_path IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_reass IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_frag IPV6)
set(IDEMIP_SUITE_CAP_test_ip6_forward IPV6)
set(IDEMIP_SUITE_CAP_test_nd6      IPV6)
set(IDEMIP_SUITE_CAP_test_dad      IPV6)
set(IDEMIP_SUITE_CAP_test_slaac    IPV6)
set(IDEMIP_SUITE_CAP_test_iid      IPV6)
set(IDEMIP_SUITE_CAP_test_rdnss    IPV6)
set(IDEMIP_SUITE_CAP_test_nat64    IPV6 NAT64)
set(IDEMIP_SUITE_CAP_test_dnssl    IPV6 DNSSL)
set(IDEMIP_SUITE_CAP_test_pd_preferred IPV6 PD_PREFERRED)
set(IDEMIP_SUITE_CAP_test_ra       IPV6 ND6_ROUTER)
set(IDEMIP_SUITE_CAP_test_mld6     IPV6)
set(IDEMIP_SUITE_CAP_test_tcp      TCP)
set(IDEMIP_SUITE_CAP_test_udp      UDP)
set(IDEMIP_SUITE_CAP_test_tcp_pcb  TCP)
set(IDEMIP_SUITE_CAP_test_tcp_isn  TCP)
# tcp_ao signs over both pseudo-headers, and the packets of RFC 9235 come in both versions.
set(IDEMIP_SUITE_CAP_test_tcp_ao   TCP IPV4 IPV6)
# tcp_icmp takes the errors of both ICMP versions through dispatch.
set(IDEMIP_SUITE_CAP_test_tcp_icmp TCP IPV4 IPV6 TCP_ICMP)
set(IDEMIP_SUITE_CAP_test_tcp_window TCP)
set(IDEMIP_SUITE_CAP_test_tcp_address TCP IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_ip4_source_route TCP IPV4)
# tcp_accecn takes a SYN cookie through dispatch.
set(IDEMIP_SUITE_CAP_test_tcp_accecn TCP IPV4 TCP_ACCECN)
# tcp_time_wait opens its connections through dispatch.
set(IDEMIP_SUITE_CAP_test_tcp_time_wait TCP IPV4 TCP_TIME_WAIT_REUSE)
set(IDEMIP_SUITE_CAP_test_tcp_in   TCP IPV4)
# tcp_out builds both pseudo-headers, RFC 9293 sec 3.1 over IPv4 and RFC 8200 sec 8.1 over IPv6.
set(IDEMIP_SUITE_CAP_test_tcp_out  TCP IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_tcp_send TCP IPV4 IPV6 IP_OUTPUT)
set(IDEMIP_SUITE_CAP_test_tcp_link TCP IPV4 IPV6 IP_OUTPUT)
# The forwarding path has a case for each version of IP, and one version is enough.
set(IDEMIP_SUITE_CAP_test_forward  IP_OUTPUT FORWARD)
set(IDEMIP_SUITE_ONE_OF_test_forward IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_querier  IP_OUTPUT FORWARD QUERIER IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_router_link IP_OUTPUT FORWARD)
set(IDEMIP_SUITE_ONE_OF_test_router_link IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_security_router IPV4 IP4_SECURITY IP_OUTPUT FORWARD ICMP_ERRORS)
set(IDEMIP_SUITE_CAP_test_full_tables6 IPV6 TCP UDP IP_OUTPUT NDP RESOLVER)
set(IDEMIP_SUITE_CAP_test_full_tables IPV4 TCP UDP IP_OUTPUT IP4_CONFIG RESOLVER)
set(IDEMIP_SUITE_CAP_test_security_host IPV4 IP4_SECURITY IP_OUTPUT IP4_CONFIG TCP UDP)
set(IDEMIP_SUITE_CAP_test_ndp      IPV6 IP_OUTPUT NDP)
set(IDEMIP_SUITE_CAP_test_ndp_link IPV6 IP_OUTPUT NDP)
set(IDEMIP_SUITE_CAP_test_ip4_config_link IPV4 IP_OUTPUT IP4_CONFIG)
set(IDEMIP_SUITE_CAP_test_ip6_config_link IPV6 UDP IP_OUTPUT NDP IP6_CONFIG)
set(IDEMIP_SUITE_CAP_test_ip6_subnets_link IPV6 UDP IP_OUTPUT NDP IP6_CONFIG DHCP6_PD ND6_ROUTER IP6_SUBNETS FORWARD)
set(IDEMIP_SUITE_CAP_test_sixrd_if IPV4 IPV6 SIXRD IP_OUTPUT)
set(IDEMIP_SUITE_CAP_test_dslite_if IPV4 IPV6 DSLITE IP_OUTPUT)
set(IDEMIP_SUITE_CAP_test_dslite_link IPV4 IPV6 DSLITE UDP IP_OUTPUT NDP IP6_CONFIG DHCP6_PD ND6_ROUTER IP6_SUBNETS FORWARD)
set(IDEMIP_SUITE_CAP_test_sixrd_link IPV4 IPV6 SIXRD UDP IP_OUTPUT NDP IP6_CONFIG DHCP6_PD ND6_ROUTER IP6_SUBNETS FORWARD)
set(IDEMIP_SUITE_CAP_test_nat64_link IPV6 UDP IP_OUTPUT NDP RESOLVER NAT64 NAT64_DNS)
set(IDEMIP_SUITE_CAP_test_resolver_link IPV4 UDP IP_OUTPUT IP4_CONFIG RESOLVER)
set(IDEMIP_SUITE_CAP_test_resolver UDP IP_OUTPUT RESOLVER)
set(IDEMIP_SUITE_ONE_OF_test_resolver IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_udp_pcb  UDP)
set(IDEMIP_SUITE_CAP_test_udp_options UDP)
set(IDEMIP_SUITE_CAP_test_udp_group UDP UDP_GROUPS)
set(IDEMIP_SUITE_ONE_OF_test_udp_group IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_udp_reass UDP UDP_OPTIONS)
set(IDEMIP_SUITE_CAP_test_udp_out UDP IP_OUTPUT UDP_OUTPUT)
set(IDEMIP_SUITE_ONE_OF_test_udp_out IPV4 IPV6)
# udplite checks both pseudo-headers, the RFC 768 one over IPv4 and the RFC 8200 sec 8.1 one.
set(IDEMIP_SUITE_CAP_test_udplite  UDP IPV4 IPV6)
# raw_pcb.h opens under IPV4 or IPV6, either one being an IP layer to bind a protocol number on. Its
# suite exercises both, so it needs both.
set(IDEMIP_SUITE_CAP_test_raw_pcb  IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_dhcp4    IPV4)
set(IDEMIP_SUITE_CAP_test_dhcp6    IPV6)
set(IDEMIP_SUITE_CAP_test_dns      UDP)
set(IDEMIP_SUITE_CAP_test_sha512   SHA512)
set(IDEMIP_SUITE_CAP_test_sha_engine SHA512)
set(IDEMIP_SUITE_CAP_test_aes_engine AES_CTR)
set(IDEMIP_SUITE_CAP_test_md4 MD4)
set(IDEMIP_SUITE_CAP_test_sha3 SHA3)
set(IDEMIP_SUITE_CAP_test_aes_ctr AES_CTR)
set(IDEMIP_SUITE_CAP_test_aes_gcm AES_GCM)
set(IDEMIP_SUITE_CAP_test_aes_ccm AES_CCM)
set(IDEMIP_SUITE_CAP_test_chacha20 CHACHA20_POLY1305)
set(IDEMIP_SUITE_CAP_test_poly1305 CHACHA20_POLY1305)
set(IDEMIP_SUITE_CAP_test_chacha20_poly1305_ssh CHACHA20_POLY1305)
set(IDEMIP_SUITE_CAP_test_hkdf HKDF)
set(IDEMIP_SUITE_CAP_test_kdf_counter KDF_COUNTER)
set(IDEMIP_SUITE_CAP_test_entropy_source ENTROPY_SOURCE)
set(IDEMIP_SUITE_CAP_test_hmac_drbg HMAC_DRBG)
set(IDEMIP_SUITE_CAP_test_hmac_drbg_error HMAC_DRBG)
set(IDEMIP_SUITE_CAP_test_chacha20_rng CHACHA20_RNG)
set(IDEMIP_SUITE_CAP_test_x25519 X25519)
set(IDEMIP_SUITE_CAP_test_fe25519 X25519)
set(IDEMIP_SUITE_CAP_test_ed25519 ED25519)
set(IDEMIP_SUITE_CAP_test_crypto_kat SHA512 AES_GCM X25519 ED25519 HKDF CHACHA20_POLY1305)
set(IDEMIP_SUITE_CAP_test_rsa_kat RSA SHA512)
set(IDEMIP_SUITE_CAP_test_dh_group14 DH_GROUP14)
set(IDEMIP_SUITE_CAP_test_rsa RSA)
set(IDEMIP_SUITE_CAP_test_ecdsa_p256 ECDSA_P256)
set(IDEMIP_SUITE_CAP_test_ecdh_p256 ECDH_P256)
set(IDEMIP_SUITE_CAP_test_modn RSA)
set(IDEMIP_SUITE_CAP_test_p256 ECDSA_P256)
set(IDEMIP_SUITE_CAP_test_modn_engine DH_GROUP14 RSA ECDSA_P256 ECDH_P256)
set(IDEMIP_SUITE_CAP_test_ml_kem ML_KEM)
set(IDEMIP_SUITE_CAP_test_ml_dsa ML_DSA)
set(IDEMIP_SUITE_CAP_test_ml_kem_fault ML_KEM TWIDDLE_CHECK)
set(IDEMIP_SUITE_CAP_test_ml_dsa_fault ML_DSA TWIDDLE_CHECK)
set(IDEMIP_SUITE_CAP_test_prehash ML_DSA)
set(IDEMIP_SUITE_CAP_test_slh_dsa SLH_DSA)
set(IDEMIP_SUITE_CAP_test_lms LMS)
set(IDEMIP_SUITE_CAP_test_sntrup761 SNTRUP761)
# core/ has no gate of its own, and every other capability requires ETHERNET, so that is the gate a
# core unit is present under.
set(IDEMIP_SUITE_CAP_test_timeouts ETHERNET)
set(IDEMIP_SUITE_CAP_test_stats    ETHERNET)
# tick drives the receive path and both address families' services: reassembly ageing on each, and
# the MLD report delay. A case behind IDEMIP_ENABLE_IPV6 is still one the runner declares and calls.
set(IDEMIP_SUITE_CAP_test_tick     IPV4 IPV6)
set(IDEMIP_SUITE_CAP_test_output   IPV4 IP_OUTPUT)
set(IDEMIP_SUITE_CAP_test_output6  IPV6 IP_OUTPUT)
# dispatch is the join, so its suite carries one frame all the way to a binding in each of the four.
set(IDEMIP_SUITE_CAP_test_dispatch IPV4 IPV6 TCP UDP)
# test_checksum has no gate: checksum.h is a base facility, ungated like ProtoCore's mmgr/endian.h.
# test_loopback drives ARP (RFC 826), ICMP (RFC 792), IPv4 fragmentation (RFC 791 sec 3.2), UDP and
# TCP over two instances, so it needs all three. IDEMIP_ENABLE_IPV4 already requires
# IDEMIP_ENABLE_ETHERNET.
set(IDEMIP_SUITE_CAP_test_loopback IPV4 TCP UDP)

set(IDEMIP_SKIPPED "")

# Unity is the same for each suite, so a build compiles it one time.
add_library(idemip_unity OBJECT "${unity_SOURCE_DIR}/src/unity.c")
if(IDEMIP_CASE_SELECT)
    target_sources(idemip_unity PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/support/case_select.c")
endif()
target_include_directories(idemip_unity PRIVATE "${unity_SOURCE_DIR}/src" "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(idemip_unity PRIVATE idemip idemip_warnings idemip_host_hooks)
# Unity compares 64-bit values by itself where a pointer has 64 bits alone. The suites have such values on each target.
target_compile_definitions(idemip_unity PRIVATE UNITY_SUPPORT_64)

# What the library never sends, tested over each frame of each suite (test/support/wire_audit.h). The linker puts the check
# in front of the two calls that a frame leaves by, the one to a driver and the one to the loopback interface. A link of the whole program has no such call left, and the build
# that times the entries has a wrapper of its own.
set(IDEMIP_WIRE_AUDIT OFF)
if(UNIX AND NOT APPLE AND NOT IDEMIP_LTO AND NOT IDEMIP_WCET AND IDEMIP_SOURCES MATCHES "src/netif/dma\\.c")
    set(IDEMIP_WIRE_AUDIT ON)
endif()
add_library(idemip_wire_audit OBJECT "${CMAKE_CURRENT_SOURCE_DIR}/support/wire_audit.c")
target_include_directories(idemip_wire_audit PRIVATE "${unity_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}")
target_link_libraries(idemip_wire_audit PRIVATE idemip idemip_warnings)
target_compile_definitions(idemip_wire_audit PRIVATE UNITY_SUPPORT_64 IDEMIP_WIRE_AUDIT_WRAP=$<BOOL:${IDEMIP_WIRE_AUDIT}>)

foreach(suite_src ${IDEMIP_SUITE_SOURCES})
    get_filename_component(suite_dir "${suite_src}" DIRECTORY)
    get_filename_component(suite_name "${suite_dir}" NAME)
    set(runner "${suite_dir}/unity_runner.c")

    set(missing "")
    foreach(cap IN LISTS IDEMIP_SUITE_CAP_${suite_name})
        if(NOT IDEMIP_ENABLE_${cap})
            list(APPEND missing "IDEMIP_ENABLE_${cap}=OFF")
        endif()
    endforeach()
    set(absent "")
    set(present OFF)
    foreach(cap IN LISTS IDEMIP_SUITE_ONE_OF_${suite_name})
        if(IDEMIP_ENABLE_${cap})
            set(present ON)
        else()
            list(APPEND absent "IDEMIP_ENABLE_${cap}=OFF")
        endif()
    endforeach()
    if(NOT present)
        list(APPEND missing ${absent})
    endif()
    if(missing)
        list(JOIN missing ", " missing_text)
        list(APPEND IDEMIP_SKIPPED "${suite_name} (${missing_text})")
        continue()
    endif()

    # Regenerated whenever the cases change, so a new case is registered without re-configuring.
    add_custom_command(
        OUTPUT "${runner}"
        COMMAND ${Python3_EXECUTABLE} "${IDEMIP_HARNESS}" runners gen "${suite_dir}" --unity "${IDEMIP_UNITY_RB}"
        DEPENDS "${suite_src}" "${IDEMIP_HARNESS}"
        COMMENT "idemIP: generating Unity runner for ${suite_name}"
        VERBATIM
    )

    add_executable(${suite_name} "${suite_src}" "${runner}" $<TARGET_OBJECTS:idemip_unity>)
    target_include_directories(${suite_name} PRIVATE
        "${unity_SOURCE_DIR}/src"
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
    target_link_libraries(${suite_name} PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
    target_compile_definitions(${suite_name} PRIVATE UNITY_SUPPORT_64)
    target_sources(${suite_name} PRIVATE $<TARGET_OBJECTS:idemip_wire_audit>)
    if(IDEMIP_WIRE_AUDIT)
        target_link_options(${suite_name} PRIVATE "LINKER:--wrap=idemip_dma_tx_post,--wrap=idemip_loopif_output")
    endif()
    # The build links many suites at the same time, so each link takes one job. The program is the same.
    if(IDEMIP_LTO AND IDEMIP_IPO_OK)
        target_link_options(${suite_name} PRIVATE $<$<C_COMPILER_ID:GNU>:-flto=1>)
    endif()
    if(IDEMIP_CASE_SELECT)
        set_property(SOURCE "${runner}" APPEND PROPERTY COMPILE_DEFINITIONS UNITY_USE_COMMAND_LINE_ARGS)
    endif()

    # test_refusals has a table of each public entry, from the headers of src/.
    if(suite_name STREQUAL "test_refusals")
        set(refusals "${CMAKE_CURRENT_BINARY_DIR}/refusals")
        file(GLOB_RECURSE headers CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/*.h")
        file(MAKE_DIRECTORY "${refusals}")
        add_custom_command(
            OUTPUT "${refusals}/refusals.inc"
            COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/refusals.py" "${CMAKE_SOURCE_DIR}/src" "${refusals}/refusals.inc"
            DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/refusals.py" ${headers}
            COMMENT "idemIP: listing each entry that takes a borrow"
            VERBATIM
        )
        target_sources(${suite_name} PRIVATE "${refusals}/refusals.inc")
        target_include_directories(${suite_name} PRIVATE "${refusals}")
    endif()

    # test_clock tests the padded call, which the header gates out unless the build has it. So this
    # one suite turns it on for itself. The value reaches every target as a PUBLIC definition of
    # idemip, so the suite unsets it and sets it again as compile options. CMake writes definitions
    # before flags, so the -U and the -D come after the inherited -D, with no redefinition.
    #
    # The suite states its clock too: the tick reading that it defines counts nanoseconds of a fake
    # clock, which the suite reads as a clock of one gigahertz that the caller runs. Where the build
    # states a clock, the suite keeps that one.
    if(suite_name STREQUAL "test_clock")
        target_compile_options(${suite_name} PRIVATE
            $<$<C_COMPILER_ID:GNU,Clang>:-UIDEMIP_ENABLE_TIME_DETERMINISM;-DIDEMIP_ENABLE_TIME_DETERMINISM=1>)
        if(IDEMIP_CLOCK_HZ STREQUAL "")
            target_compile_definitions(${suite_name} PRIVATE EMBED_CLOCK_HZ=1000000000u)
        endif()
        if(IDEMIP_CLOCK_SOURCE STREQUAL "")
            target_compile_definitions(${suite_name} PRIVATE EMBED_CLOCK_SOURCE=EMBED_CLOCK_CALLER)
        endif()

        # Where the library has no padded call, the suite compiles the one translation unit itself.
        # Where the library has it, the suite must not: both would define the same entries.
        if(NOT IDEMIP_ENABLE_TIME_DETERMINISM)
            target_sources(${suite_name} PRIVATE "${CMAKE_SOURCE_DIR}/src/time_determinism.c")
        endif()
    endif()

    # test_sha_engine tests the hashes with an accelerator. It sets the value for itself, as test_clock
    # does, and it compiles the hash modules at that value.
    if(suite_name STREQUAL "test_sha_engine")
        target_compile_options(${suite_name} PRIVATE
            $<$<C_COMPILER_ID:GNU,Clang>:-UIDEMIP_SHA_ENGINE;-DIDEMIP_SHA_ENGINE=1>)
        target_sources(${suite_name} PRIVATE "${CMAKE_SOURCE_DIR}/src/sha1.c"
                                             "${CMAKE_SOURCE_DIR}/src/sha256.c"
                                             "${CMAKE_SOURCE_DIR}/src/crypto/hash/sha512.c")
    endif()

    # test_aes_engine does the same for the cipher, and for the CMAC and the counter mode over it.
    if(suite_name STREQUAL "test_aes_engine")
        target_compile_options(${suite_name} PRIVATE
            $<$<C_COMPILER_ID:GNU,Clang>:-UIDEMIP_AES_ENGINE;-DIDEMIP_AES_ENGINE=1>)
        target_sources(${suite_name} PRIVATE "${CMAKE_SOURCE_DIR}/src/crypto/cipher/aes.c"
                                             "${CMAKE_SOURCE_DIR}/src/crypto/cipher/aes_ctr.c"
                                             "${CMAKE_SOURCE_DIR}/src/aes_cmac.c")
    endif()

    # test_modn_engine does the same for the products of big numbers and the modules over them.
    if(suite_name STREQUAL "test_modn_engine")
        target_compile_options(${suite_name} PRIVATE
            $<$<C_COMPILER_ID:GNU,Clang>:-UIDEMIP_MODN_ENGINE;-DIDEMIP_MODN_ENGINE=1>)
        foreach(part IN ITEMS modn dh_group14 rsa p256 ecdsa_p256 ecdh_p256)
            target_sources(${suite_name} PRIVATE "${CMAKE_SOURCE_DIR}/src/crypto/asymmetric/${part}.c")
        endforeach()
    endif()

    # A suite of an accelerator has its own copy of the units that it tests, and a stub would take the one of the library.
    if(NOT suite_name MATCHES "_engine$")
        idemip_time_the_calls(${suite_name} suite)
    endif()

    set_target_properties(${suite_name} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")

    add_test(NAME ${suite_name} COMMAND ${suite_name})
    list(APPEND IDEMIP_BUILT "${suite_name}")
endforeach()

# --- the fuzz corpus, replayed ------------------------------------------------
# test/fuzz/fuzz_dispatch.c is a libFuzzer harness where clang builds it, and the same file with a
# main() where anything else does. This is that second form: it replays the seed corpus and reports
# the first input that breaks one of the invariants it reads back after every frame.
#
# The point is that the corpus runs. A seed is a frame far enough into the walk that a mutation
# starting from it reaches somewhere, so it is also a case worth running as it stands - and this
# way a fuzzer finding, once written into the corpus by the program that generates it, is checked
# by every build on every compiler rather than only where -fsanitize=fuzzer exists.
#
# It carries no IDEMIP_SUITE_CAP_ line because it needs none: the harness is written over the same
# capability conditionals the library is, and a seed whose family is off is a frame the walk turns
# away, which is a case too.
set(IDEMIP_FUZZ_CORPUS "${CMAKE_BINARY_DIR}/fuzz_corpus")
add_custom_command(
    OUTPUT "${IDEMIP_FUZZ_CORPUS}.stamp"
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/seed_corpus.py" "${IDEMIP_FUZZ_CORPUS}"
    COMMAND ${CMAKE_COMMAND} -E touch "${IDEMIP_FUZZ_CORPUS}.stamp"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/seed_corpus.py"
    COMMENT "idemIP: writing the fuzz seed corpus"
    VERBATIM
)
add_custom_target(fuzz_corpus_files DEPENDS "${IDEMIP_FUZZ_CORPUS}.stamp")

add_executable(fuzz_replay "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_dispatch.c")
target_compile_definitions(fuzz_replay PRIVATE IDEMIP_FUZZ_STANDALONE=1)
target_include_directories(fuzz_replay PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(fuzz_replay PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
add_dependencies(fuzz_replay fuzz_corpus_files)
idemip_time_the_calls(fuzz_replay program)
set_target_properties(fuzz_replay PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
add_test(NAME fuzz_corpus COMMAND ${CMAKE_COMMAND}
         -DIDEMIP_REPLAY=$<TARGET_FILE:fuzz_replay> -DIDEMIP_CORPUS=${IDEMIP_FUZZ_CORPUS}
         "-DIDEMIP_EMULATOR=${CMAKE_CROSSCOMPILING_EMULATOR}"
         -P "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/replay.cmake")
list(APPEND IDEMIP_BUILT "fuzz_corpus")

# The same for the parsers that take a whole message.
set(IDEMIP_MESSAGE_CORPUS "${CMAKE_BINARY_DIR}/message_corpus")
add_custom_command(
    OUTPUT "${IDEMIP_MESSAGE_CORPUS}.stamp"
    COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/message_corpus.py" "${IDEMIP_MESSAGE_CORPUS}"
    COMMAND ${CMAKE_COMMAND} -E touch "${IDEMIP_MESSAGE_CORPUS}.stamp"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/message_corpus.py"
    COMMENT "idemIP: writing the corpus of messages"
    VERBATIM
)
add_custom_target(message_corpus_files DEPENDS "${IDEMIP_MESSAGE_CORPUS}.stamp")
add_executable(message_replay "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_message.c")
target_compile_definitions(message_replay PRIVATE IDEMIP_FUZZ_STANDALONE=1)
target_include_directories(message_replay PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(message_replay PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
add_dependencies(message_replay message_corpus_files)
idemip_time_the_calls(message_replay program)
set_target_properties(message_replay PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
add_test(NAME message_corpus COMMAND ${CMAKE_COMMAND}
         -DIDEMIP_REPLAY=$<TARGET_FILE:message_replay> -DIDEMIP_CORPUS=${IDEMIP_MESSAGE_CORPUS}
         "-DIDEMIP_EMULATOR=${CMAKE_CROSSCOMPILING_EMULATOR}"
         -P "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/replay.cmake")
list(APPEND IDEMIP_BUILT "message_corpus")

# The library is LTO bitcode in such a build, so the link of a program that takes it is an LTO link too.
if(IDEMIP_LTO AND IDEMIP_IPO_OK)
    set_target_properties(fuzz_replay message_replay PROPERTIES INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
endif()

# The validation vectors of NIST. Each build compiles the program that calls the crypto. IDEMIP_ACVP gets the files that
# acvp/manifest.txt names, with the digest of each one, and adds two tests for each operation of the manifest: the
# vectors, and the proof that a wrong expected value fails. The files stay in IDEMIP_ACVP_CACHE.
add_executable(acvp_run "${CMAKE_CURRENT_SOURCE_DIR}/acvp/acvp_run.c")
target_include_directories(acvp_run PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(acvp_run PRIVATE idemip idemip_warnings idemip_host_hooks)
set_target_properties(acvp_run PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
option(IDEMIP_ACVP "Get the validation vectors of NIST and run them" OFF)
set(IDEMIP_ACVP_CACHE "${CMAKE_BINARY_DIR}/acvp" CACHE PATH "Where the validation vectors of NIST are kept")
if(IDEMIP_ACVP AND NOT (IDEMIP_ENABLE_SHA512 AND IDEMIP_ENABLE_SHA3))
    message(FATAL_ERROR "IDEMIP_ACVP needs IDEMIP_CRYPTO_ALL: the manifest has vectors for each module of src/crypto")
endif()
if(IDEMIP_ACVP)
    set(IDEMIP_ACVP_LIST "${CMAKE_CURRENT_SOURCE_DIR}/acvp/manifest.txt")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${IDEMIP_ACVP_LIST}")
    file(STRINGS "${IDEMIP_ACVP_LIST}" acvp_files REGEX "^[^ #]+ [0-9a-f]+ https://")
    include("${CMAKE_CURRENT_SOURCE_DIR}/acvp/fetch.cmake")
    foreach(line IN LISTS acvp_files)
        string(REGEX MATCH "^([^ ]+) ([0-9a-f]+) (https://.+)$" acvp_line "${line}")
        idemip_fetch("${CMAKE_MATCH_3}" "${IDEMIP_ACVP_CACHE}/${CMAKE_MATCH_1}" ${CMAKE_MATCH_2})
    endforeach()
    file(STRINGS "${IDEMIP_ACVP_LIST}" acvp_operations REGEX "^acvp_[a-z0-9_]+ ")
    list(TRANSFORM acvp_operations REPLACE " .*" "")
    list(REMOVE_DUPLICATES acvp_operations)
    foreach(operation IN LISTS acvp_operations)
        set(acvp_command ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/acvp/acvp.py" --program $<TARGET_FILE:acvp_run>
                         --cache "${IDEMIP_ACVP_CACHE}" --only ${operation})
        add_test(NAME ${operation} COMMAND ${acvp_command})
        add_test(NAME ${operation}_prove COMMAND ${acvp_command} --prove)
        list(APPEND IDEMIP_BUILT ${operation} ${operation}_prove)
    endforeach()
endif()

# The proof that the build of IDEMIP_CONSTANT_TIME sees a leak. Each program leaks a secret, by an address or by a branch,
# and the test passes only where the sanitizer reports it.
if(IDEMIP_CONSTANT_TIME)
    add_executable(constant_time_leak "${CMAKE_CURRENT_SOURCE_DIR}/constant_time/leak.c")
    target_include_directories(constant_time_leak PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(constant_time_leak PRIVATE idemip idemip_warnings idemip_test_program idemip_host_hooks)
    set_target_properties(constant_time_leak PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
    add_test(NAME constant_time_sees_an_address COMMAND constant_time_leak)
    add_test(NAME constant_time_sees_a_branch COMMAND constant_time_leak branch)
    set_tests_properties(constant_time_sees_an_address constant_time_sees_a_branch PROPERTIES
                         PASS_REGULAR_EXPRESSION "MemorySanitizer: use-of-uninitialized-value")
    list(APPEND IDEMIP_BUILT constant_time_sees_an_address constant_time_sees_a_branch)
endif()

# The capability check: one translation unit with no IDEMIP_ENABLE_* definition, and the header of
# support/capabilities on its include path. The build stops where idemip_config.h does not read that
# header. The check takes the include paths and the word of the library, and none of its capabilities.
get_target_property(IDEMIP_CHECK_LINKS idemip LINK_LIBRARIES)
get_target_property(IDEMIP_CHECK_DEFINES idemip INTERFACE_COMPILE_DEFINITIONS)
list(FILTER IDEMIP_CHECK_DEFINES EXCLUDE REGEX "^IDEMIP_")
add_library(idemip_capabilities_header OBJECT "${CMAKE_CURRENT_SOURCE_DIR}/support/capabilities/capabilities_header.c")
target_include_directories(idemip_capabilities_header PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/.." "${CMAKE_CURRENT_SOURCE_DIR}/support/capabilities")
target_compile_definitions(idemip_capabilities_header PRIVATE ${IDEMIP_CHECK_DEFINES})
target_link_libraries(idemip_capabilities_header PRIVATE ${IDEMIP_CHECK_LINKS})

list(LENGTH IDEMIP_BUILT IDEMIP_BUILT_COUNT)
message(STATUS "idemIP: ${IDEMIP_BUILT_COUNT} test suites")
if(IDEMIP_SKIPPED)
    list(LENGTH IDEMIP_SKIPPED IDEMIP_SKIPPED_COUNT)
    message(STATUS "idemIP: ${IDEMIP_SKIPPED_COUNT} suites NOT built, their capability is off:")
    foreach(s ${IDEMIP_SKIPPED})
        message(STATUS "idemIP:   ${s}")
    endforeach()
endif()
