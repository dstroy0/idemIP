# MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
#
# mmgr_add_suite() - one CTest target per environment for the suite in the current directory.
#
# A suite is a directory holding exactly one .c with file-scope `void test_<name>(void)` cases.
# harness.py turns that into unity_runner.c through Unity's own generator and refuses a suite whose
# cases the generator would walk past.
#
#   mmgr_add_suite(test_endian)
#   mmgr_add_suite(test_memoriam_praetereo CAPABILITY DMA)
#   mmgr_add_suite(test_word16 ENVIRONMENT word16)
#   mmgr_add_suite(test_mmgr_string_shim_symbols LINK string_shim)
#
# LINK names a module that mmgr_<env> leaves out, an OPT_IN module, which the suite links as well. A suite links one
# only to check that module, since the module takes names that every other suite gets from the C library.
#
# CAPABILITY names a config option the suite cannot be built without. The capability names
# translation units that are not in the library when it is off, and so the suite would fail to link.
# It is skipped loudly - silently dropping it leaves a passing run that tested less than it looks
# like. Unity's generator reads case names out of the source text and does not see a preprocessor
# conditional. A case cannot be compiled out of a suite: the whole suite is what a capability
# gates.
#
# ENVIRONMENT pins the suite to one entry in MMGR_ENVIRONMENTS. An environment suite asserts the
# widths of one environment, and so building it against the others would assert a lane that was never
# selected and fail for the right reason at the wrong target.


# floor and the rest of <math.h> live in a separate libm on glibc, which a link reaches only when
# asked. MinGW folds them into its C runtime, and so the Windows host links without this.
find_library(MMGR_LIBM m)

# support/host_threads.c starts the threads a contention case runs on. On older glibc pthreads is a
# library of its own, and Threads::Threads names it there and nothing on Windows.
find_package(Threads REQUIRED)

function(mmgr_add_suite suite_name)
    cmake_parse_arguments(ARG "" "CAPABILITY;ENVIRONMENT" "LINK" ${ARGN})

    set(suite_dir "${CMAKE_CURRENT_SOURCE_DIR}")
    set(suite_src "${suite_dir}/${suite_name}.c")
    set(runner "${suite_dir}/unity_runner.c")

    if(NOT EXISTS "${suite_src}")
        message(FATAL_ERROR "MMgr: ${suite_name} has no ${suite_name}.c - a suite directory holds exactly one")
    endif()

    if(ARG_CAPABILITY AND NOT MMGR_ENABLE_${ARG_CAPABILITY})
        set_property(GLOBAL APPEND PROPERTY MMGR_SUITES_SKIPPED
                     "${suite_name} (MMGR_ENABLE_${ARG_CAPABILITY}=OFF)")
        return()
    endif()

    # One runner per suite and not per environment: the cases are the same source either way.
    #
    # A target holds the custom command, and the executables depend on the TARGET and not each on
    # the OUTPUT. With the Makefile generator, an OUTPUT that several targets consume becomes a rule
    # in each of their build.make files. So the environment builds of one suite race to write the
    # same unity_runner.c. A target that links it mid-write gets a file with no main(). That shows
    # as `undefined reference to WinMain`, because the linker looks for another entry point when
    # main() is absent.
    add_custom_command(
        OUTPUT "${runner}"
        COMMAND ${Python3_EXECUTABLE} "${MMGR_HARNESS}" runners gen "${suite_dir}" --unity "${MMGR_UNITY_RB}"
        DEPENDS "${suite_src}" "${MMGR_HARNESS}"
        COMMENT "MMgr: generating Unity runner for ${suite_name}"
        VERBATIM
    )
    add_custom_target(${suite_name}_runner DEPENDS "${runner}")
    set_source_files_properties("${runner}" PROPERTIES GENERATED TRUE)

    # guard_page.c and host_wait.c set the POSIX feature macros ahead of their first include. That
    # is too late where an environment forces a header in first. The checks environment does, and
    # its <stdio.h> settles glibc's feature set as strict C11. That leaves sigjmp_buf, sigaction, the
    # futex call and the monotonic clock out of scope. On the command line they are in place
    # before any header comes in.
    if(NOT WIN32)
        set_source_files_properties("${MMGR_TEST_ROOT}/support/guard_page.c" PROPERTIES
            COMPILE_DEFINITIONS "_POSIX_C_SOURCE=200809L;_DEFAULT_SOURCE=1")
        set_source_files_properties("${MMGR_TEST_ROOT}/support/host_wait.c" PROPERTIES
            COMPILE_DEFINITIONS "_GNU_SOURCE=1")
    endif()
    # guard_page.c holds its flags in C11 _Atomic objects, and cl takes _Atomic only behind this switch
    if(CMAKE_C_COMPILER_ID STREQUAL "MSVC")
        set_source_files_properties("${MMGR_TEST_ROOT}/support/guard_page.c" PROPERTIES
            COMPILE_OPTIONS "/experimental:c11atomics")
    endif()

    foreach(entry IN LISTS MMGR_ENVIRONMENTS)
        mmgr_env_name("${entry}" env defs)
        if(ARG_ENVIRONMENT AND NOT env STREQUAL ARG_ENVIRONMENT)
            continue()
        endif()

        set(target ${suite_name}_${env})

        # support/guard_page.c arms a no-access page either side of a buffer. It is the only
        # instrument that catches a read past a bound, since a read leaves nothing behind for a
        # poison pattern to notice. Linked into every suite for the same reason platform_host.c is.
        # Which suites want it is their business, and where nothing calls it the linker drops it.
        #
        # support/platform_host.c supplies mmgr_platform_context_id(), which the library declares
        # and does not define. Linked into every suite and not only the ones that need it. Which
        # environments call it is MMGR_NEEDS_CONTEXT_ID's business. A suite list that has to
        # track that condition is a second copy of it, ready to disagree. Where nothing calls it,
        # the linker drops it.
        #
        # support/host_threads.c and support/host_wait.c link the same way and for the same reason.
        add_executable(${target}
            "${suite_src}"
            "${runner}"
            "${unity_SOURCE_DIR}/src/unity.c"
            "${MMGR_TEST_ROOT}/support/platform_host.c"
            "${MMGR_TEST_ROOT}/support/guard_page.c"
            "${MMGR_TEST_ROOT}/support/host_threads.c"
            "${MMGR_TEST_ROOT}/support/host_wait.c")
        add_dependencies(${target} ${suite_name}_runner)
        target_include_directories(${target} PRIVATE
            "${unity_SOURCE_DIR}/src"
            "${MMGR_TEST_ROOT}"
            "${MMGR_TEST_ROOT}/support"
        )
        # mmgr_<env> carries this environment's definitions and its include root. So the suite
        # compiles with exactly the widths the library under it has. mmgr_flags is
        # deliberately not linked: test/ is exempt from the src/ warning set, and Unity's assertion
        # macros do not survive -Wconversion.
        # Unity compiles its float and double assertions out unless asked. The unity.c file builds
        # into each suite target and no two suites share it. So a define here reaches both the cases and the
        # assertion bodies they call.
        target_compile_definitions(${target} PRIVATE UNITY_INCLUDE_DOUBLE UNITY_INCLUDE_FLOAT)
        # On C11 Unity reaches for <stdnoreturn.h>, whose `noreturn` macro turns the Windows CRT's
        # own __declspec(noreturn) into an error in every header after it. Handed the keyword
        # itself, Unity never includes it.
        if(CMAKE_C_COMPILER_ID STREQUAL "MSVC" OR CMAKE_C_SIMULATE_ID STREQUAL "MSVC")
            target_compile_definitions(${target} PRIVATE UNITY_NORETURN=_Noreturn)
        endif()
        # An OPT_IN module comes first, so its names are the ones the link takes
        foreach(module IN LISTS ARG_LINK)
            target_link_libraries(${target} PRIVATE mmgr_${module}_${env})
        endforeach()
        target_link_libraries(${target} PRIVATE mmgr_${env} Threads::Threads)
        # support/host_wait.c defines the turnstiles' waits on the host's address wait, which on Windows is
        # WaitOnAddress in the synchronization library
        if(WIN32)
            target_link_libraries(${target} PRIVATE synchronization)
        endif()
        if(MMGR_LIBM)
            target_link_libraries(${target} PRIVATE ${MMGR_LIBM})
        endif()
        set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test/${env}")

        add_test(NAME ${target} COMMAND ${target})
        set_property(GLOBAL APPEND PROPERTY MMGR_SUITES_BUILT "${target}")
    endforeach()

    # The device suite: each case in a kernel of its own on the GPU (support/device_unity.h), at the widths of the
    # host environment, which the device modules take. harness.py writes its unit from the source of the suite. A
    # suite that includes a header that the device pass has no body for is skipped loudly, with the header named.
    # A suite pinned to another environment, or one that links an OPT_IN module, has no device form.
    if(MMGR_DEVICE AND ((NOT ARG_ENVIRONMENT) OR (ARG_ENVIRONMENT STREQUAL "host")) AND (NOT ARG_LINK))
        execute_process(
            COMMAND ${Python3_EXECUTABLE} "${MMGR_HARNESS}" runners device "${suite_dir}" --check
            OUTPUT_VARIABLE refusal
            OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE refused)
        if(refused)
            set_property(GLOBAL APPEND PROPERTY MMGR_SUITES_SKIPPED "${suite_name}_device (${refusal})")
        else()
            set(target ${suite_name}_device)
            set(unit "${CMAKE_CURRENT_BINARY_DIR}/${target}.cu")
            add_custom_command(
                OUTPUT "${unit}"
                COMMAND ${Python3_EXECUTABLE} "${MMGR_HARNESS}" runners device "${suite_dir}" --out "${unit}"
                DEPENDS "${suite_src}" "${MMGR_HARNESS}"
                COMMENT "MMgr: writing the device suite of ${suite_name}"
                VERBATIM)
            # device_unity.cu holds Unity's assertions for both passes in place of unity.c. The unit includes
            # device_hooks.cu, the hooks of the device pass that the suite does not define. host_wait.c and
            # platform_host.c give the host pass its hooks, as each host suite links them
            add_executable(${target}
                "${unit}"
                "${MMGR_TEST_ROOT}/support/device_unity.cu"
                "${MMGR_TEST_ROOT}/support/platform_host.c"
                "${MMGR_TEST_ROOT}/support/host_wait.c")
            mmgr_device_properties(${target})
            target_include_directories(${target} PRIVATE
                "${unity_SOURCE_DIR}/src"
                "${MMGR_TEST_ROOT}"
                "${MMGR_TEST_ROOT}/support"
                "${suite_dir}")
            # A failed assertion returns from its call, as a device has no setjmp. nvcc warns of each call of Unity
            # that unity_internals.h declares for the host and device_unity.cu defines for both passes (20040)
            target_compile_definitions(${target} PRIVATE UNITY_INCLUDE_DOUBLE UNITY_INCLUDE_FLOAT UNITY_EXCLUDE_SETJMP_H)
            target_compile_options(${target} PRIVATE "$<$<COMPILE_LANGUAGE:CUDA>:SHELL:-diag-suppress 20040>")
            target_link_libraries(${target} PRIVATE mmgr_device Threads::Threads)
            if(WIN32)
                target_link_libraries(${target} PRIVATE synchronization)
            endif()
            if(MMGR_LIBM)
                target_link_libraries(${target} PRIVATE ${MMGR_LIBM})
            endif()
            set_target_properties(${target} PROPERTIES
                RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test/device"
                CUDA_RESOLVE_DEVICE_SYMBOLS ON)
            add_test(NAME ${target} COMMAND ${target})
            set_tests_properties(${target} PROPERTIES LABELS "device")
            set_property(GLOBAL APPEND PROPERTY MMGR_SUITES_BUILT "${target}")
        endif()
    endif()
endfunction()
