#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""What the object code of the library calls outside itself, and the most stack that a call can use.

A compiler can add a call that no source line has: a copy of a struct, or a division of 64 bits on a word of 32. DO-178C
Table A-7 objective 9 asks for that code, and sec 6.3.4 f asks for the use of the stack. The source shows neither. This tool
reads a build:

  - Each symbol that the library needs from outside is in the register below, with who has it.
  - No function calls itself, by any way. So the use of the stack has a bound.
  - No function takes an amount of stack that only the run knows.
  - A function that calls through a pointer is in the register, because the stack behind the pointer is of the caller.
  - The deepest way through the library is not over the limit.
  - A function of src/crypto that divides is in the register with the public value that it divides. The time of a divide
    depends on its operands, and a compiler can make one of a remainder that the source has with a constant.

    cmake -S . -B build/objects -DCMAKE_BUILD_TYPE=None -DCMAKE_C_FLAGS="-Os -ffreestanding -fcallgraph-info=su" -DIDEMIP_LTO=OFF
    cmake --build build/objects --target idemip
    python tools/dev_env/objects.py build/objects

The stack comes from the files that -fcallgraph-info=su of GCC writes. Clang has none, and --symbols reads the symbols alone.
"""
import argparse
import collections
import os
import re
import subprocess
import sys

# What MMgr gives. This is each function of it that idemIP needs.
MMGR = """mmgr_ascii_lower mmgr_buf_zero mmgr_cellul_len mmgr_memor_chr mmgr_memor_cmp mmgr_memor_cpy mmgr_memor_move_up mmgr_memor_set
mmgr_proxim_load mmgr_proxim_put mmgr_proxim_read mmgr_rd_be mmgr_rd_le mmgr_wr_be mmgr_wr_le"""
# What a compiler can call for a struct that it copies or clears. C11 lets a freestanding compiler need them, so each target
# has them.
COMPILER = "memcpy memset"
# On a word of 32 bits, a quotient of 64 bits. TCP has them for its congestion window, and src/crypto may not.
HELPERS = "__divdi3 __udivdi3 __udivmoddi4"
OUTSIDE = set((MMGR + " " + COMPILER + " " + HELPERS).split())
# The functions of src/crypto that can divide, for each compiler, and what they divide.
DIVIDES = {
    "the length of the key": "idemip_aes_key",
    "the number of a set of parameters": "lms_check lms_key idemip_slh_dsa_check idemip_slh_dsa_generate idemip_slh_dsa_sign "
                                         "idemip_slh_dsa_sizes idemip_slh_dsa_verify slh_call",
    "the octets of a public key or of a ciphertext": "snt_decode",
    "the count of a loop": "kem_transform dsa_transform",
}

# The functions that call through a pointer of the caller: the network driver, and the source of random octets.
POINTERS = {
    "the network driver": "idemip_dma_rx_take idemip_dma_rx_post idemip_dma_unpin idemip_dma_tx_take idemip_dma_tx_post "
                          "idemip_phy_poll_link idemip_phy_rx_claim idemip_phy_rx_release idemip_phy_tx_claim idemip_phy_tx_commit "
                          "idemip_phy_mdio_read idemip_phy_mdio_write",
    "the source of random octets": "idemip_chacha20_rng_reseed entropy_samples snt_words idemip_sntrup761_generate "
                                   "idemip_slh_dsa_generate idemip_slh_dsa_sign idemip_ml_dsa_generate idemip_ml_dsa_sign "
                                   "idemip_ml_kem_generate idemip_ml_kem_encaps idemip_p256_generate idemip_rsa_pss_sign",
}
# Octets, for GCC at -Os on a machine with 8-octet pointers. The driver and an interrupt come on top.
LIMIT = 4096

NODE = re.compile(r'node: \{ title: "([^"]+)" label: "([^"]*)"')
EDGE = re.compile(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"')
DIVIDE = re.compile(r":\s+(?:i?div[bwlq]?|[us]div)\s|\b__\w*(?:div|mod)[a-z]*[0-9]+\b")
SIZE = re.compile(r"(\d+) bytes \(([^)]+)\)")


def short(name):
    """The name of a function with no path and no mark of a copy that the compiler made."""
    return re.sub(r"\.(?:constprop|isra|part|cold)(?:\.\d+)?", "", name.split(":")[-1])


def symbols(archive, option):
    done = subprocess.run(["nm", option, archive], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    return {line.split()[-1] for line in done.stdout.decode().splitlines() if len(line.split()) >= 2}


def outside(archive):
    # The linker makes the table of a program that can move.
    return symbols(archive, "-u") - symbols(archive, "--defined-only") - {"_GLOBAL_OFFSET_TABLE_"}


def dividing(root):
    """The functions of src/crypto that divide, by an instruction or by a helper, and the number of functions read."""
    out, count = set(), 0
    for folder, _, names in os.walk(root):
        for name in sorted(names):
            if "/idemip.dir/src/crypto" not in folder.replace(os.sep, "/") or not name.endswith(".o"):
                continue
            done = subprocess.run(["objdump", "-dr", "--no-show-raw-insn", os.path.join(folder, name)], stdout=subprocess.PIPE, check=True)
            function = ""
            for line in done.stdout.decode().splitlines():
                start = re.match(r"[0-9a-f]+ <([^>]+)>:", line)
                if start:
                    function = short(start.group(1))
                    count += 1
                elif DIVIDE.search(line):
                    out.add(function)
    return out, count


def graph(root):
    """The stack of each function of src/ and of MMgr, the calls between them, and what is not static."""
    size, calls, loose = {}, collections.defaultdict(set), []
    for folder, _, names in os.walk(root):
        for name in names:
            if not name.endswith(".ci"):
                continue
            with open(os.path.join(folder, name), encoding="utf-8") as handle:
                text = handle.read()
            for title, label in NODE.findall(text):
                found = SIZE.search(label)
                if found:
                    size[title] = int(found.group(1))
                    if found.group(2) not in ("static", "dynamic,bounded"):
                        loose.append(title)
            for one, other in EDGE.findall(text):
                calls[one].add(other)
    return size, calls, loose


def deepest(size, calls):
    """(octets, the way) of the deepest call, and the first loop of the calls, or nothing."""
    done, loop = {}, []
    for start in sorted(size):
        ahead = [(start, iter(sorted(calls.get(start, ()))))] if start not in done else []
        path = [start]
        while ahead and not loop:
            name, left = ahead[-1]
            following = next((one for one in left if one not in done), None)
            if following is None:
                best = max((done[one] for one in calls.get(name, ()) if one in done), default=(0, ()))
                done[name] = (size.get(name, 0) + best[0], (name,) + best[1])
                ahead.pop()
                path.pop()
            elif following in path:
                loop = path[path.index(following):] + [following]
            else:
                ahead.append((following, iter(sorted(calls.get(following, ())))))
                path.append(following)
    return max(done.values(), default=(0, ())), loop


def main():
    sys.setrecursionlimit(5000)
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("build")
    parser.add_argument("--symbols", action="store_true", help="read the symbols alone")
    args = parser.parse_args()
    archives = [os.path.join(folder, name) for folder, _, names in os.walk(args.build) for name in names if name == "libidemip.a"]
    if len(archives) != 1:
        print("%s has %d libraries of the name libidemip.a, and this tool reads one" % (args.build, len(archives)))
        return 1
    needed = outside(archives[0])
    bad = ["%s: the object code needs it, and the register does not have it" % one for one in sorted(needed - OUTSIDE)]
    print("%d symbols from outside: %s" % (len(needed), " ".join(sorted(needed))))
    found, count = dividing(args.build)
    public = {one for names in DIVIDES.values() for one in names.split()}
    print("%d functions of src/crypto, and %d divide a public value" % (count, len(found & public)))
    bad += ["%s: it divides, and the register does not say that the value is public" % one for one in sorted(found - public)]
    if count == 0:
        bad.append("%s has no object of src/crypto that this tool can read" % args.build)
    if not args.symbols:
        size, calls, loose = graph(args.build)
        own = [one for one in size if ":" not in one or "/src/" in one]
        if len(own) < 100:
            print("%s has no call graph that this tool can read" % args.build)
            return 1
        listed = {one for names in POINTERS.values() for one in names.split()}
        through = {short(one) for one, to in calls.items() if "__indirect_call" in to and "/MMgr/" not in one
                   and not short(one).startswith("mmgr_")}
        bad += ["%s: it calls through a pointer, and the register does not have it" % one for one in sorted(through - listed)]
        bad += ["%s: the register has it, and it calls through no pointer" % one for one in sorted(listed - through)]
        bad += ["%s: only the run knows its stack" % short(one) for one in sorted(loose)]
        (octets, way), loop = deepest(size, calls)
        if loop:
            bad.append("a function calls itself: " + " > ".join(short(one) for one in loop))
        else:
            print("%d functions, and no function calls itself" % len(size))
            print("the deepest call has %d octets of stack:" % octets)
            print("  " + " > ".join("%s %d" % (short(one), size.get(one, 0)) for one in way))
            if octets > LIMIT:
                bad.append("the deepest call has %d octets of stack, and the limit is %d" % (octets, LIMIT))
    print("\n".join(bad + ["%d failures" % len(bad)]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
