// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file replay_main.h
 * @brief The main function of a fuzz harness with no fuzzer: it replays the files of its command line.
 *
 * A harness includes this file only where IDEMIP_FUZZ_STANDALONE is defined.
 */

#ifndef IDEMIP_TEST_FUZZ_REPLAY_MAIN_H
#define IDEMIP_TEST_FUZZ_REPLAY_MAIN_H

#include "support/idemip_os.h"

/** @brief The entry of the harness, which the fuzzer of clang calls by this name. */
int LLVMFuzzerTestOneInput(const embed_u8 *data, embed_size octets);

/** @brief Whether the replay writes each input. The option -v sets it. */
static int fuzz_verbose;

// The same harness with no fuzzer behind it: it replays the files it is handed and reports the
// first one that does not come back. That is what makes the corpus a regression suite rather than
// a directory - it runs on every build and every compiler, not only where libFuzzer is - and it is
// how a crash file is reproduced by someone who has no clang.
int main(int argc, char **argv)
{
    static embed_u8 buf[64u * 1024u];
    int first = 1;
    // The cap is the size of "-v" with its terminator. cellul.eq loads the last word whole, so the flag has room for
    // it.
    static const char verbose_flag[EMBED_SIZEOF("-v") + MMGR_SWAR_BYTES - 1u] = "-v";
    if (argc > 1 && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = argv[1], .other = verbose_flag,
                               .cap = EMBED_SIZEOF("-v"), .ci = EMBED_FALSE))
    {
        fuzz_verbose = 1;
        first = 2;
    }
    // With this flag, each input gives its name and what the library did, for test/verify/verify.py.
    static const char traced_flag[EMBED_SIZEOF("-t") + MMGR_SWAR_BYTES - 1u] = "-t";
    if (argc > 1 && EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = argv[1], .other = traced_flag,
                               .cap = EMBED_SIZEOF("-t"), .ci = EMBED_FALSE))
    {
        fuzz_traced = 1;
        first = 2;
    }
    for (int i = first; i < argc; i++)
    {
        if (fuzz_traced)
        {
            (void)IDEMIP_OS_PRINT(IDEMIP_OS_OUT, TEXT_SPEC(TEXT_LIT("input "), MMGR_STR, TEXT_LIT("\n")),
                                  MMGR_VSTR(argv[i]));
        }
        if (fuzz_verbose)
        {
            (void)IDEMIP_OS_PRINT(IDEMIP_OS_OUT, TEXT_SPEC(MMGR_STR, TEXT_LIT("\n")), MMGR_VSTR(argv[i]));
        }
        const IdemIpOsHandle file = idemip_os_open(argv[i], IDEMIP_OS_READ);
        const embed_i32 n = (file != -1) ? idemip_os_read(file, buf, (embed_u32)EMBED_SIZEOF(buf)) : -1;
        if (file != -1)
        {
            idemip_os_close(file);
        }
        if (n < 0)
        {
            (void)IDEMIP_OS_PRINT(IDEMIP_OS_ERR,
                                  TEXT_SPEC(TEXT_LIT("fuzz_replay: cannot read "), MMGR_STR, TEXT_LIT("\n")),
                                  MMGR_VSTR(argv[i]));
            return 1;
        }
        (void)LLVMFuzzerTestOneInput(buf, (embed_u32)n);
    }
    (void)IDEMIP_OS_PRINT(
        IDEMIP_OS_OUT,
        TEXT_SPEC(TEXT_LIT("fuzz_replay: "), MMGR_U32, TEXT_LIT(" inputs replayed, every invariant held\n")),
        MMGR_VU32((embed_u32)(argc - first)));
    return 0;
}

#endif // IDEMIP_TEST_FUZZ_REPLAY_MAIN_H
