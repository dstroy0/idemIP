// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The clock and the random word that a call gives to the units behind it.
//
// A model of a host puts NOT_GIVEN into the operand of each unit, makes the call, and then looks at each operand. A
// unit that the call did not reach has NOT_GIVEN still, and each other one must have the value of the call.

#ifndef IDEMIP_TEST_SUPPORT_TIME_GIVEN_H
#define IDEMIP_TEST_SUPPORT_TIME_GIVEN_H

#include "src/idemip_config.h"
#include "unity.h"

#define NOT_GIVEN 0xDEADBEEFu

static inline void expect_given(embed_u32 got, embed_u32 right, const char *what)
{
    if (got != NOT_GIVEN)
    {
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(right, got, what);
    }
}

// The two operands of one unit, ahead of a call and behind it.
#define GIVE_NOTHING(args_) ((args_).now_ms = NOT_GIVEN, (args_).rand = NOT_GIVEN)
#define EXPECT_GIVEN(args_, now_, rand_, what_)                                                                        \
    (expect_given((args_).now_ms, (now_), what_ " has another clock"),                                                 \
     expect_given((args_).rand, (rand_), what_ " has another random word"))

#endif // IDEMIP_TEST_SUPPORT_TIME_GIVEN_H
