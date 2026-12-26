/* embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file host_threads.h
 * @brief Host threads for a suite that needs contention, started where the platform's headers are
 *        out of the suite's sight.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-10-23
 *
 * @note The generator of Unity copies every #include of a suite into its runner and reads no #if. A
 *       suite with windows.h on one arm and pthread.h on the other passes the runner both. The
 *       headers of the platform are in host_threads.c alone.
 */
#ifndef HOST_THREADS_H
#define HOST_THREADS_H

/** @brief The max threads host_threads_run starts at once. */
#define HOST_THREADS_MAX 16u

/**
 * @brief Runs count host threads, and each one calls each once. Waits for every one to end.
 *
 * @param[in] each  The work every thread does.
 * @param[in] count Threads to start, at max HOST_THREADS_MAX.
 * @return          1 where every thread started and ended, 0 where the system refused one or count
 *                  passed HOST_THREADS_MAX.
 */
int host_threads_run(void (*each)(void), unsigned int count);

/**
 * @brief The rest of this thread's time slice given to another thread.
 *
 * @note A wait loop calls it on each turn. Thus a thread that waits does not retain a core from the thread that it
 *       waits for, on a host with fewer cores than threads.
 */
void host_threads_yield(void);

#endif
