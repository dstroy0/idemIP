# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Hand every seed in the corpus to the replay binary, one hundred in a call, because the command line of Windows has
# 32767 characters at the most. The glob is done here rather
# than at configure time because the corpus is written by the build: a seed added to
# seed_corpus.py is replayed by the next `ctest` without re-configuring, and a corpus that came out
# empty is a failure and not a pass over nothing.

file(GLOB IDEMIP_SEEDS "${IDEMIP_CORPUS}/*.bin")
list(LENGTH IDEMIP_SEEDS IDEMIP_SEED_COUNT)
if(IDEMIP_SEED_COUNT EQUAL 0)
    message(FATAL_ERROR "fuzz_corpus: no seed in ${IDEMIP_CORPUS} - seed_corpus.py wrote nothing")
endif()

# A build for another target runs its programs in an emulator. A build for this machine names none.
math(EXPR IDEMIP_LAST "${IDEMIP_SEED_COUNT} - 1")
foreach(IDEMIP_FROM RANGE 0 ${IDEMIP_LAST} 100)
    list(SUBLIST IDEMIP_SEEDS ${IDEMIP_FROM} 100 IDEMIP_GROUP)
    execute_process(COMMAND ${IDEMIP_EMULATOR} "${IDEMIP_REPLAY}" ${IDEMIP_GROUP} RESULT_VARIABLE IDEMIP_RC)
    if(NOT IDEMIP_RC EQUAL 0)
        message(FATAL_ERROR "fuzz_corpus: the replay of the seeds from ${IDEMIP_FROM} on reported ${IDEMIP_RC}")
    endif()
endforeach()
