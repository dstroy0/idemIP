cmake_minimum_required(VERSION 3.20)
project(MMgr VERSION 3.0.0 LANGUAGES C)

# Everything here is host-buildable and host-testable by design. There is no cross-toolchain step
# and no board in the loop: the widths that make a target different are compile-time knobs. A
# 16-bit SWAR lane runs on this machine through one define, with no need to own the hardware.

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Exported for clangd, for the CodeQL and Sonar runs, and for tools/dev_env.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(MMGR_BUILD_TESTS "Build the unit tests" ON)
option(MMGR_BUILD_BENCH "Build the benchmarks" OFF)
option(MMGR_FUZZ "Build the libFuzzer harness, which needs clang" OFF)
option(MMGR_WERROR "Treat warnings as errors" OFF)
option(MMGR_LTO "Link-time optimization" ON)
option(MMGR_MODULE_OPTIMIZE "Take the optimization level a module names, off for a coverage build" ON)

# The device environment. Each module builds a second time as CUDA, mmgr_<module>_device, and each suite gets a
# <suite>_device target whose runner runs each case in a kernel on the GPU. A tree that asks for it and finds no CUDA
# compiler stops, because a device tree that builds no device code reports a pass that tested nothing.
option(MMGR_DEVICE "Build every module and suite for the GPU as well, through nvcc" OFF)
if(MMGR_DEVICE)
  include(CheckLanguage)
  check_language(CUDA)
  if(NOT CMAKE_CUDA_COMPILER)
    message(FATAL_ERROR "MMgr: MMGR_DEVICE is on and the configure step finds no CUDA compiler")
  endif()
  # native asks nvcc for the part in this machine, which cmake 3.24 and later can read. An older cmake takes the part
  # from CMAKE_CUDA_ARCHITECTURES
  if(NOT CMAKE_CUDA_ARCHITECTURES)
    if(CMAKE_VERSION VERSION_LESS 3.24)
      message(FATAL_ERROR "MMgr: cmake ${CMAKE_VERSION} cannot read the part, define CMAKE_CUDA_ARCHITECTURES")
    endif()
    set(CMAKE_CUDA_ARCHITECTURES native)
  endif()
  enable_language(CUDA)
  find_package(CUDAToolkit REQUIRED)
endif()

# Capabilities. Each one says the part has something: an engine, external memory, somewhere to
# defer work to. A build for a part without it must not carry the code that would use it.
#
# Named here in one list because every module target gets every capability as a definition. The
# library and the suites that exercise it can never disagree about which are present. A gate only
# on which suites build decides what runs under test and not what goes into the build, the wrong half.
set(MMGR_CAPABILITIES DMA EXTRAM)

option(MMGR_ENABLE_DMA "The part has a DMA engine" OFF)
option(MMGR_ENABLE_EXTRAM "The part has external RAM" OFF)

# The DMA schedule's knobs, as NAME=value pairs separated by semicolons: PRAET_CHANNELS,
# PRAET_SETTLE_MICROS, PRAET_KEEPALIVE_MICROS, PRAET_RECOVERY, EMBED_CLOCK_HZ and EMBED_CLOCK_SOURCE,
# with EMBED_CLOCK_CORE where the clock source reads one. Empty by default, because none of them has
# a value that is right for every part. An unset knob gets its name in a warning and
# src/memoriam_praetereo/praet_iudex.h stops the build, unless MMGR_ACCEPT_DEFAULTS is in the list.
# Read only where MMGR_ENABLE_DMA is on.
set(MMGR_PRAET_KNOBS "" CACHE STRING "DMA schedule knobs, NAME=value pairs separated by semicolons")

# Test only. Points every namespace entry that has a libc equivalent at libc. The whole suite
# runs against libc unchanged and any disagreement is a finding. The libc is the oracle. A str or
# mem entry with decades in the field took harder blows than anything written here.
#
# It is the only thing that makes src/ include a header outside the budget. For that reason it is a
# separate option and never a default. The library exists to give a target with no libc these
# entries.

# ------------------------------------------------------------------------------------------------
# Optimization
# ------------------------------------------------------------------------------------------------
# LTO, because this library is seventeen small modules that call each other and the calls between
# them are the cost. Measured in test/bench: mmgr_memor_chr over 512 bytes is 610 cycles when its
# SWAR entries are out-of-line calls and 187 when the linker may inline them. The hot entries are
# EMBED_INLINE in their headers now: LTO carries nothing for those - it still does for
# every cross-module call that is not.
if(MMGR_LTO)
  include(CheckIPOSupported)
  check_ipo_supported(RESULT _ipo OUTPUT _ipo_why)
  if(_ipo)
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
  else()
    message(STATUS "MMgr: LTO unavailable, continuing without it (${_ipo_why})")
  endif()
endif()

# MinSizeRel is -Os by default, and -Os is the wrong trade for this library. It declines to inline
# the small branch-free entries that ARE the library. The calls it saves space on are the calls
# that cost the max. An embedded build that reaches for MinSizeRel wants small, not slow-and-small.
foreach(_lang C)
  string(REPLACE "-Os" "-O2" CMAKE_${_lang}_FLAGS_MINSIZEREL "${CMAKE_${_lang}_FLAGS_MINSIZEREL}")
endforeach()

# ------------------------------------------------------------------------------------------------
# Dependencies
# ------------------------------------------------------------------------------------------------
# deps/ declares what this build fetches from GitHub and holds the checkout. It comes before
# mmgr_flags below, which links embedded_types::embedded_types.
add_subdirectory(deps)

# One place. A warning worth its cost is on for the library, the tests and the benches alike.
add_library(mmgr_flags INTERFACE)

# Carried on mmgr_flags so every module, suite and bench that takes the flags also takes the include
# directory. A target that reaches include/mmgr.h needs the three embed headers behind it.
target_link_libraries(mmgr_flags INTERFACE embedded_types::embedded_types)

# GNU ld on PE-COFF retains a weak default's offset in its section as an addend on every reference to
# it. A program's definition that replaces the default then lands that many bytes off. A section for each definition puts
# every default at offset 0, where the addend is nothing
if(MINGW AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
  target_compile_options(mmgr_flags INTERFACE -ffunction-sections -fdata-sections)
endif()
# /GS puts a stack cookie in each function with a buffer, and the C runtime defines the cookie and its check. src/
# makes no call to the C runtime, and so the frontend of cl, which cl and clang-cl both take, builds it with /GS-
if(CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
  target_compile_options(mmgr_flags INTERFACE /GS-)
endif()
target_compile_options(mmgr_flags INTERFACE
  $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic;-Wshadow;-Wconversion;-Wsign-conversion;-Wcast-align;-Wcast-qual;-Wstrict-prototypes;-Wmissing-prototypes;-Wpointer-arith;-Wvla>
  $<$<AND:$<BOOL:${MMGR_WERROR}>,$<C_COMPILER_ID:GNU,Clang>>:-Werror>
)

# ------------------------------------------------------------------------------------------------
# Environments
# ------------------------------------------------------------------------------------------------
# An "environment" is one set of compile-time widths. The whole library and the whole test suite
# build once per environment. A change that only breaks the 16-bit SWAR lane fails a build here,
# with no wait for someone to own that hardware.
#
# Each entry is  name|definitions  with definitions separated by semicolons escaped as commas below,
# because a CMake list cannot nest. As a flat list, a new environment is one line.
#
#   host      whatever this machine is: EMBED_WORD_BITS derives from UINTPTR_MAX. The default build.
#   word32    a 32-bit word on a 64-bit host. Catches anything that assumed a word holds a pointer.
#   word16    the narrowest word. Likely to expose an off-by-one in a tail.
#   idx16     a 16-bit index against a 64-bit word, the pairing the static assertion in
#             embed_types.h exists to police.
#   checks    debug checks compiled in. MMGR_DEBUG_CHECKS selects the trapping MMGR_ASSERT in
#             test/support/mmgr_host_traps.h. An expectation a caller broke fails a test here
#             in place of being a no-op nobody notices. It is the only environment where an assert is
#             evaluated.
set(MMGR_ENVIRONMENTS
  "host|"
  "word32|EMBED_WORD_BITS=32"
  "word16|EMBED_WORD_BITS=16"
  "idx16|EMBED_INDEX_BITS=16"
  "checks|MMGR_DEBUG_CHECKS=1"
)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(MMgrModule)

# No list of modules here. Each directory declares itself with mmgr_add_module(). A new one is
# a new directory plus a line in src/mmgr/CMakeLists.txt, and nothing central has to stay in step.
add_subdirectory(src)

if(MMGR_BUILD_TESTS)
  enable_testing()
  add_subdirectory(test)
endif()

# Added here and not from test/CMakeLists.txt: it does not depend on the tests, on or off.
# Nested under MMGR_BUILD_TESTS it silently produced nothing for -DMMGR_BUILD_BENCH=ON alone, which
# is exactly how a bench gets measured against a build nobody meant to measure.
if(MMGR_BUILD_BENCH)
  add_subdirectory(test/bench)
endif()
