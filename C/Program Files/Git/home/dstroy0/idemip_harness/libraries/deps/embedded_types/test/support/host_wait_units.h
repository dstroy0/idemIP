/* embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file host_wait_units.h
 * @brief The limit of a wait in the unit of each host: a timespec for the futex and the timed sleep, microseconds
 *        for __ulock_wait, and milliseconds for WaitOnAddress.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-12
 *
 * @note host_wait.c converts each limit through these functions, and test/prove/host_wait_prove.c checks them under
 *       CBMC. The backoff gives a limit of 2^30 ns at max, and backoff_prove.c proves that bound.
 * @note A limit of EMBED_WAIT_INFINITE has no conversion here. Each host gives it its own value for no end.
 */
#ifndef HOST_WAIT_UNITS_H
#define HOST_WAIT_UNITS_H

#include "embed_types.h"

#include <time.h>

/** @brief The parameters of each conversion. */
typedef struct
{
    const embed_u64 nanoseconds; /**< The limit of the wait, in ns. */
} HostWaitLimitCfg;

/**
 * @brief The limit as the seconds and the nanoseconds of a timespec.
 *
 * @param[in] args The parameters, as HostWaitLimitCfg holds them [BORROWS].
 * @return         The timespec of the limit.
 * @warning A limit above 2^30 ns gives seconds above 1. The backoff gives no such limit.
 */
EMBED_INLINE struct timespec host_wait_timespec(const HostWaitLimitCfg *args)
{
    struct timespec span;

    // Explicit casts narrow the seconds and the nanoseconds of the limit. The nanoseconds are below 10^9, so both fit.
    span.tv_sec = (time_t)(args->nanoseconds / 1000000000ULL);
    span.tv_nsec = (long)(args->nanoseconds % 1000000000ULL);
    return span;
}

/**
 * @brief The limit in whole microseconds, rounded up, for __ulock_wait.
 *
 * @param[in] args The parameters, as HostWaitLimitCfg holds them [BORROWS].
 * @return         The microseconds.
 * @warning The sum rounds up in 64 bits, and the result narrows to 32 bits. A limit of 2^30 ns gives 1073742.
 */
EMBED_INLINE embed_u32 host_wait_microseconds(const HostWaitLimitCfg *args)
{
    // Explicit cast narrows the microseconds, which host_wait_prove.c bounds below 2^32
    return (embed_u32)((args->nanoseconds + 999ULL) / 1000ULL);
}

/**
 * @brief The limit in whole milliseconds, rounded up, for WaitOnAddress. A limit below one millisecond gives one.
 *
 * @param[in] args The parameters, as HostWaitLimitCfg holds them [BORROWS].
 * @return         The milliseconds.
 * @warning The sum rounds up in 64 bits, and the result narrows to 32 bits. A limit of 2^30 ns gives 1074.
 */
EMBED_INLINE embed_u32 host_wait_milliseconds(const HostWaitLimitCfg *args)
{
    // Explicit cast narrows the milliseconds, which host_wait_prove.c bounds at 1074
    return (embed_u32)((args->nanoseconds + 999999ULL) / 1000000ULL);
}

#endif
