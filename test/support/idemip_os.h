// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file idemip_os.h
 * @brief The console, the files and the clocks of an idemIP test or tool program, over the calls of the OS.
 *
 * A program of this tree takes no C library call. Each call here goes to the OS: the Win32 calls of kernel32 on
 * Windows, and the POSIX calls on each other host. The text of a line is built with numer of MMgr first, and the
 * octets then go out. A file is a handle: an intptr_t that is -1 where the open failed.
 */

#ifndef IDEMIP_TEST_SUPPORT_IDEMIP_OS_H
#define IDEMIP_TEST_SUPPORT_IDEMIP_OS_H

#include <stddef.h>
#include <stdint.h>

#include "memoria_operor/memoria_operor.h" // memor.set: the spaces of a pad
#include "numeros_scribo/numeros_scribo.h" // numer.build: the text of a line
#include "src/idemip_config.h"             // the alignment that MMgr reads, set before its first header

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
#include <time.h> // clock_gettime: the clocks of POSIX
#include <unistd.h>
#endif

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
    static inline int idemip_os_write(uint8_t stream, const void *buf, size_t len)
    {
#if defined(_WIN32)
        HANDLE const out = GetStdHandle(stream == IDEMIP_OS_ERR ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
        DWORD done = 0u;
        return WriteFile(out, buf, (DWORD)len, &done, NULL) ? (int)done : -1;
#else
    return (int)write(stream == IDEMIP_OS_ERR ? 2 : 1, buf, len);
#endif
    }

/** @brief Write one string literal to the console stream @p stream_. */
#define IDEMIP_OS_SAY(stream_, text_) idemip_os_write((stream_), (text_), sizeof(text_) - 1u)

    /**
     * @brief Write the fields of @p spec, filled with @p vals, to the console stream @p stream.
     *
     * @return the octets of the line, or 0 where it did not fit IDEMIP_OS_LINE_MAX
     */
    static inline size_t idemip_os_put(uint8_t stream, const mmgr_field *spec, const mmgr_fval *vals, size_t nvals)
    {
        char line[IDEMIP_OS_LINE_MAX];
        const size_t n = EMBED_CALL(numer.build, NumerosCfg, .out = line, .cap = sizeof(line), .spec = spec,
                                    .vals = vals, .nvals = nvals);
        if (n != 0u)
        {
            (void)idemip_os_write(stream, line, n);
        }
        return n;
    }

    /**
     * @brief Write spaces at @p at until the cell that starts at @p start is @p width octets wide.
     *
     * @return the offset after the cell
     */
    static inline size_t idemip_os_pad(char *out, size_t cap, size_t start, size_t at, size_t width)
    {
        const size_t want = start + width;
        const size_t end = (want < cap) ? want : cap - 1u;
        if (at >= end)
        {
            return at;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out + at, .bytes = end - at, .val = (uint8_t)' ');
        return end;
    }

    /** @brief Open the file at @p path in @p mode, an IDEMIP_OS_READ or IDEMIP_OS_WRITE value. Returns the handle, or
     * -1. */
    static inline intptr_t idemip_os_open(const char *path, uint8_t mode)
    {
#if defined(_WIN32)
        HANDLE const h =
            (mode == IDEMIP_OS_WRITE)
                ? CreateFileA(path, GENERIC_WRITE, 0u, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
                : CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        return (h == INVALID_HANDLE_VALUE) ? (intptr_t)-1 : (intptr_t)h;
#else
    return (intptr_t)((mode == IDEMIP_OS_WRITE) ? open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644)
                                                : open(path, O_RDONLY));
#endif
    }

    /** @brief The handle of the standard input, for idemip_os_read. */
    static inline intptr_t idemip_os_input(void)
    {
#if defined(_WIN32)
        return (intptr_t)GetStdHandle(STD_INPUT_HANDLE);
#else
    return (intptr_t)STDIN_FILENO;
#endif
    }

    /** @brief Read at most @p len octets of the file @p handle into @p buf. Returns the octets read, 0 at the end, or
     * -1. */
    static inline int32_t idemip_os_read(intptr_t handle, void *buf, uint32_t len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return ReadFile((HANDLE)handle, buf, len, &done, NULL) ? (int32_t)done : -1;
#else
    return (int32_t)read((int)handle, buf, len);
#endif
    }

    /** @brief Write @p len octets of @p buf to the file @p handle. Returns the octets written, or -1. */
    static inline int32_t idemip_os_file_write(intptr_t handle, const void *buf, uint32_t len)
    {
#if defined(_WIN32)
        DWORD done = 0u;
        return WriteFile((HANDLE)handle, buf, len, &done, NULL) ? (int32_t)done : -1;
#else
    return (int32_t)write((int)handle, buf, len);
#endif
    }

    /** @brief The octets of the file @p handle, or -1. The read position does not move. */
    static inline int64_t idemip_os_size(intptr_t handle)
    {
#if defined(_WIN32)
        DWORD high = 0u;
        const DWORD low = GetFileSize((HANDLE)handle, &high);
        return (low == INVALID_FILE_SIZE && GetLastError() != NO_ERROR) ? -1 : (int64_t)(((uint64_t)high << 32) | low);
#else
    const off_t at = lseek((int)handle, 0, SEEK_CUR);
    const off_t end = lseek((int)handle, 0, SEEK_END);
    (void)lseek((int)handle, at, SEEK_SET);
    return (at < 0 || end < 0) ? -1 : (int64_t)end;
#endif
    }

    /** @brief Close the file @p handle. */
    static inline void idemip_os_close(intptr_t handle)
    {
#if defined(_WIN32)
        (void)CloseHandle((HANDLE)handle);
#else
    (void)close((int)handle);
#endif
    }

    /** @brief The seconds of a monotonic clock. Only the difference of two readings has a meaning. */
    static inline double idemip_os_monotonic_seconds(void)
    {
#if defined(_WIN32)
        LARGE_INTEGER count;
        LARGE_INTEGER rate;
        (void)QueryPerformanceCounter(&count);
        (void)QueryPerformanceFrequency(&rate);
        return (double)count.QuadPart / (double)rate.QuadPart;
#else
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
    }

#ifdef __cplusplus
}
#endif

#endif // IDEMIP_TEST_SUPPORT_IDEMIP_OS_H
