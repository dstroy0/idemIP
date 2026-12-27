#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The stubs of the build of IDEMIP_WCET: one for each public entry of the library.

  wrap.py <nm> <libidemip.a> <src> <folder>

It writes stubs.S, the options of the linker that send each call to its stub, and the name of each entry. A stub keeps the
registers of the arguments and of the result, so it needs no prototype. It is for x86-64 and the System V calls.
"""
import os
import re
import subprocess
import sys

COMMON = """    .section .note.GNU-stack,"",@progbits
    .text
    .p2align 4
wcet_call:
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %r8
    pushq %r9
    pushq %r10
    subq $16, %rsp
    movl %r11d, %edi
    movq 72(%rsp), %rsi
    call wcet_enter@PLT
    addq $16, %rsp
    popq %r10
    popq %r9
    popq %r8
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    addq $8, %rsp
    call *%r10
    subq $8, %rsp
    pushq %rax
    pushq %rdx
    subq $8, %rsp
    call wcet_leave@PLT
    addq $8, %rsp
    movq %rax, 16(%rsp)
    popq %rdx
    popq %rax
    ret
"""
# The hook says which calls have no time in this run, and such a call goes to its entry with nothing more.
STUB = """    .globl __wrap_%s
__wrap_%s:
    movq __real_%s@GOTPCREL(%%rip), %%r10
    cmpl $0, %s(%%rip)
    jne 1f
    movl $%d, %%r11d
    jmp wcet_call
1:  jmp *%%r10
"""


def entries(listing):
    """The functions that the library gives to a program."""
    return sorted(set(re.findall(r"^[0-9a-f]+ T (idemip_\w+)$", listing, re.M)))


def units(source):
    """The entries whose one operand is the borrow of their unit, from the headers of src/."""
    out = set()
    for where, _, names in os.walk(source):
        for name in names:
            if name.endswith(".h"):
                with open(os.path.join(where, name), encoding="utf-8") as handle:
                    out |= set(re.findall(r"^void (idemip_\w+)\(embed_u8 \*(?:restrict )?work\);", handle.read(), re.M))
    return out


def main():
    nm, library, source, folder = sys.argv[1:]
    done = subprocess.run([nm, "--defined-only", "-g", library], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    names = entries(done.stdout.decode())
    if not names:
        print("wrap.py: %s has no entry. A library of LTO has none that nm reads" % library)
        return 1
    os.makedirs(folder, exist_ok=True)
    unit = units(source)
    table = "    .section .rodata\n    .globl wcet_is_unit\nwcet_is_unit:\n" + "".join("    .byte %d\n" % (one in unit) for one in names)
    texts = {
        "stubs.S": COMMON + "".join(STUB % (one, one, one, "wcet_skip_unit" if one in unit else "wcet_skip_other", at)
                                         for at, one in enumerate(names)) + table,
        "wrap.args": "".join("--wrap=%s\n" % one for one in names),
        "names.txt": "".join(one + "\n" for one in names),
    }
    for name, text in texts.items():
        with open(os.path.join(folder, name), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
