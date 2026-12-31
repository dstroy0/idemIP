// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_os.h
 * @brief The console, the files and the clocks of an idemIP test or tool program, over the calls of the OS.
 *
 * A program of this tree takes no C library call. Each call here goes to the OS: the Win32 calls of kernel32 on
 * Windows, and the POSIX calls on each other host. The text of a line is built with numer of MMgr first, and the
 * octets then go out. A file is an IdemIpOsHandle.
 */

#ifndef IDEMIP_TEST_SUPPORT_IDEMIP_OS_H
#define IDEMIP_TEST_SUPPORT_IDEMIP_OS_H

#include "src/idemip_config.h" // the alignment that MMgr reads, set before its first header

#include "cellularum_laboro/cellularum_laboro.h" // cellul.starts: the name of a variable of the environment
#include "memoria_operor/memoria_operor.h"       // memor.set: the spaces of a pad
#include "numeros_scribo/numeros_scribo.h"       // numer.build: the text of a line
#include "test/support/text_fields.h"            // the fields of a line

#if defined(_WIN32)
// Only the kernel calls are in use. Thus the window, message and drawing parts stay out, with each name that they
// declare.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define NOUSER
#define NOGDI
#include <windows.h>
#else
#include <fcntl.h>
#include <pthread.h> // POSIX: this header gives clock_gettime
#include <unistd.h>
/** @brief POSIX has the environment in this object, and no header has to declare it. */
extern char **environ;
#endif

/** @brief A file: what the OS calls it, or -1 where the open failed. It has the width of a pointer, as a HANDLE has. */
typedef __INTPTR_TYPE__ IdemIpOsHandle;

#ifdef __cplusplus
extern "C"
{
#endif

/** @brief The console streams: the output of the program, and its errors. */
#define IDEMIP_OS_OUT 1u
#define IDEMIP_OS_ERR 2u

/** @brief The modes of a file open: read an existing file, or write a new one in place of what is there. */
#define IDEMIP_OS_READ 1u
#define IDEMIP_OS_WRITE 2u

/** @brief The octets of one console line, its terminator included. */
#ifndef IDEMIP_OS_LINE_MAX
#define IDEMIP_OS_LINE_MAX 512u
#endif

    /** @brief Write @p len octets of @p buf to the console stream @p stream. Returns the octets written, or -1. */
    static inline int idemip_os_write(embed_u8 stream, const void *buf, embed_word len)
    {
#if defined(_WIN32)
        HANDLE const out = GetStdHandle(stream == IDEMIP_OS_ERR ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
        DWORD done = 0u;
        return WriteFile(out, buf, (DWORD)len, &done, EMBED_NULL) ? (int)done : -1;
#else
    return (int)write(stream == IDEMIP_OS_ERR ? 2 : 1, buf, len);
#endif
    }

/** @brief Write one string literal to the console stream @p stream_. */
#define IDEMIP_OS_SAY(stream_, text_) idemip_os_write((stream_), (text_), EMBED_SIZEOF((text_)) - 1u)

    /**
     * @brief Write the fields of @p spec, filled with @p vals, to the console stream @p stream.
     *
     * @return the octets of the line, or 0 where it did not fit IDEMIP_OS_LINE_MAX
     */
    static inline embed_word idemip_os_put(embed_u8 stream, const mmgr_field *spec, const mmgr_fval *vals,
                                           embed_word nvals)
    {
        char line[IDEMIP_OS_LINE_MAX];
        const embed_word n = EMBED_CALL(numer.build, NumerosCfg, .out = line, .cap = EMBED_SIZEOF(line), .spec = spec,
                                        .vals = vals, .nvals = nvals);
        if (n != 0u)
        {
            (void)idemip_os_write(stream, line, n);
        }
        return n;
    }

/** @brief Write the TEXT_SPEC fields @p spec_, with the MMGR_V values that come after them, to the stream @p stream_.
 */
#define IDEMIP_OS_PRINT(stream_, spec_, ...)                                                                           \
    idemip_os_put((stream_), (spec_), (const mmgr_fval[]){__VA_ARGS__},                                                \
                  EMBED_SIZEOF(((const mmgr_fval[]){__VA_ARGS__})) / EMBED_SIZEOF(mmgr_fval))

    /**
     * @brief Write spaces at @p at until the cell that starts at @p start is @p width octets wide.
     *
     * @return the offset after the cell
     */
    static inline embed_word idemip_os_pad(char *out, embed_word cap, embed_word start, embed_word at, embed_word width)
    {
        const embed_word want = start + width;
        // Explicit cast narrows the last offset of the line.
        const embed_word end = (want < cap) ? want : (embed_word)(cap - 1u);
        if (at >= end)
        {
            return at;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out + at, .bytes = end - at, .val = (embed_u8)' ');
        return end;
    }

    /** @brief Open the file at @p path in @p mode, an IDEMIP_OS_READ or IDEMIP_OS_WRITE value. Returns the handle, or
     * -1. */
    static inline IdemIpOsHandle idemip_os_open(const char *path, embed_u8 mode)
    {
#if defined(_WIN32)
        HANDLE const h = (mode == IDEMIP_OS_WRITE) ? CreateFileA(path, GENERIC_WRITE, 0u, EMBED_NULL, CREATE_ALWAYS,
                                                                 FILE_ATTRIBUTE_NORMAL, EMBED_NULL)
                                                   : CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, EMBED_NULL,
                                                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, EMBED_NULL);
        return (h == INVALID_HANDLE_VALUE) ? (IdemIpOsHandle)-1 : (IdemIpOsHandle)h;
#else
    return (IdemIpOsHandle)((mode == IDEMIP_OS_WRITE) ? open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)
                                                      : open(path, O_RDONLY));
#endif
    }

    /** @brief The handle of the standard input, for idemip_os_read. */
    static inline IdemIpOsHandle idemip_os_input(void)
    {
#if defined(_WIN32)
        return (IdemIpOsHandle)GetStdHandle(STD_INPUT_HANDLE);
#else
    return (IdemIpOsHandle)STDIN_FILENO;
#endif
    }

    /** @brief Read at most @p len octets of the file @p handle into @p buf. Returns the octets read, 0 at the end, or
     * -1. */
    static inline embed_i32 idemip_os_read(IdemIpOsHandle handle, void *buf, embed_u32 len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return ReadFile((HANDLE)handle, buf, len, &done, EMBED_NULL) ? (embed_i32)done : -1;
#else
    return (embed_i32)read((int)handle, buf, len);
#endif
    }

    /** @brief Write @p len octets of @p buf to the file @p handle. Returns the octets written, or -1. */
    static inline embed_i32 idemip_os_file_write(IdemIpOsHandle handle, const void *buf, embed_u32 len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return WriteFile((HANDLE)handle, buf, len, &done, EMBED_NULL) ? (embed_i32)done : -1;
#else
    return (embed_i32)write((int)handle, buf, len);
#endif
    }

    /** @brief The octets of the file @p handle, or -1. The read position does not move. */
    static inline embed_i64 idemip_os_size(IdemIpOsHandle handle)
    {
#if defined(_WIN32)
        DWORD high = 0u;
        const DWORD low = GetFileSize((HANDLE)handle, &high);
        return (low == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) ? -1
                                                                        : (embed_i64)(((embed_u64)high << 32) | low);
#else
    const off_t at = lseek((int)handle, 0, SEEK_CUR);
    const off_t end = lseek((int)handle, 0, SEEK_END);
    (void)lseek((int)handle, at, SEEK_SET);
    return (at < 0 || end < 0) ? -1 : (embed_i64)end;
#endif
    }

    /** @brief Close the file @p handle. */
    static inline void idemip_os_close(IdemIpOsHandle handle)
    {
#if defined(_WIN32)
        (void)CloseHandle((HANDLE)handle);
#else
    (void)close((int)handle);
#endif
    }

    /**
     * @brief Copy the variable @p name of the environment into @p out.
     *
     * @param name The name, with MMGR_SWAR_BYTES octets of room after its last letter.
     * @return the octets of the value, or -1 where the environment has no such name or @p out has no room
     */
    static inline embed_i32 idemip_os_variable(const char *name, char *out, embed_u32 cap)
    {
#if defined(_WIN32)
        const DWORD len = GetEnvironmentVariableA(name, out, cap);
        return (len != 0u && len < cap) ? (embed_i32)len : -1;
#else
    const embed_word name_len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = IDEMIP_OS_LINE_MAX);
    for (char *const *at = environ; at != EMBED_NULL && *at != EMBED_NULL; at++)
    {
        const char *const one = *at;
        if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = one, .other = name, .cap = name_len + 1u,
                       .ci = EMBED_FALSE) &&
            one[name_len] == '=')
        {
            const char *const value = one + name_len + 1u;
            const embed_word len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = value, .cap = (embed_word)cap);
            if (len >= cap)
            {
                return -1;
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = value, .bytes = len + 1u);
            return (embed_i32)len;
        }
    }
    return -1;
#endif
    }

    /** @brief Stop the program where it is, so that the OS or the fuzzer reports a crash. */
    static inline void idemip_os_crash(void)
    {
#if defined(_WIN32)
        DebugBreak();
#else
    __builtin_trap();
#endif
    }

    /** @brief End the program now with the exit code @p code, with no work at its end. */
    static inline void idemip_os_end(int code)
    {
#if defined(_WIN32)
        ExitProcess((UINT)code);
#else
    _exit(code);
#endif
    }

    /** @brief The nanoseconds of a monotonic clock. Only the difference of two readings has a meaning. */
    static inline embed_u64 idemip_os_monotonic_ns(void)
    {
#if defined(_WIN32)
        LARGE_INTEGER count;
        LARGE_INTEGER rate;
        (void)QueryPerformanceCounter(&count);
        (void)QueryPerformanceFrequency(&rate);
        // Explicit casts change the sign of two counts that are above zero. The whole seconds go first, so no product
        // passes 64 bits.
        const embed_u64 ticks = (embed_u64)count.QuadPart;
        const embed_u64 each = (embed_u64)rate.QuadPart;
        return ((ticks / each) * 1000000000u) + (((ticks % each) * 1000000000u) / each);
#else
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    // Explicit casts change the sign of two counts that are above zero.
    return ((embed_u64)ts.tv_sec * 1000000000u) + (embed_u64)ts.tv_nsec;
#endif
    }

#ifdef __cplusplus
}
#endif

#endif // IDEMIP_TEST_SUPPORT_IDEMIP_OS_H
