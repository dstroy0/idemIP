#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Run each program of a build some times, for its times or for the turns of its loops.

  run.py times <build> [--runs N] [--jobs N]   a build of IDEMIP_WCET: the least time of each call, in <build>/wcet. Each
                                               program runs N times for the calls of the test, and N times for the calls
                                               from one unit to another
  run.py turns <build> [--jobs N]              a build of IDEMIP_WCET_COUNT: the turns of each loop, in <build>/turns

A program does the same calls in each run, so call n of one run is call n of the next one. The operating system only adds to a
time, so the least one of the runs has the least of it. A program whose calls differ from run to run has no such pairs, and it
fails. The programs are the suites, and the replay of the two corpora of the fuzzer.
"""
import argparse
import concurrent.futures
import glob
import json
import os
import platform
import re
import struct
import subprocess
import sys
import time

DIFFERENT = 0xFFFFFFFF
NESTED = "@nested"
SLOWEST = ("test_tcp_link", "test_ndp", "test_ml_dsa", "test_slh_dsa", "test_ip6_config_link", "test_ip4_ident", "test_lms")
LEAST_RUNS = 3
LONG = 45  # seconds for all the runs of one program


def suites_of(listing):
    """The name and the program of each suite that a build has, from the listing of ctest. A folder can have old programs too.
    A suite of an accelerator has its own copy of the units, with no stub."""
    found = {one["name"]: one["command"][0] for one in json.loads(listing)["tests"] if one.get("command")}
    return [(name, [path]) for name, path in sorted(found.items()) if name.startswith("test_") and not name.endswith("_engine")]


def programs(build):
    """The name and the command of each program."""
    done = subprocess.run(["ctest", "--test-dir", build, "--show-only=json-v1"], stdout=subprocess.PIPE, check=True)
    out = suites_of(done.stdout.decode())
    for name, corpus in (("fuzz_replay", "fuzz_corpus"), ("message_replay", "message_corpus")):
        path, seeds = os.path.join(build, "test", name), sorted(glob.glob(os.path.join(build, corpus, "*.bin")))
        if os.path.isfile(path) and seeds:
            out.append((name, [path] + seeds))
    return out


def machine():
    """The processor, the system and the compiler, with no name of the computer."""
    model = platform.machine()
    if os.path.isfile("/proc/cpuinfo"):
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            found = re.search(r"^model name\s*:\s*(.*)$", handle.read(), re.M)
            model = found.group(1) if found else model
    done = subprocess.run(["cc", "--version"], stdout=subprocess.PIPE, check=False)
    first = done.stdout.decode("utf-8", "replace").splitlines()
    return "%s, %s, %s" % (" ".join(model.split()), platform.system(), first[0] if first else "cc")


def one(item, runs, variable, folder, end, more=None):
    name, command = item
    env = dict(os.environ, **(more or {}))
    env[variable] = os.path.join(folder, name + end)
    begin = time.monotonic()
    for at in range(runs):
        # A long program makes the same work many times in one run, so three runs are enough for it.
        if at >= LEAST_RUNS and time.monotonic() - begin > LONG:
            break
        try:
            # A suite can write a file where it runs, so it runs in the folder of its results.
            done = subprocess.run(command, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  timeout=600, check=False)
        except subprocess.TimeoutExpired:
            return "%s: no end after 600 s" % name
        if done.returncode != 0:
            return "%s: exit %d: %s" % (name, done.returncode, done.stdout.decode("utf-8", "replace")[-200:])
        rows = os.path.join(folder, name + end + ".rows")
        if variable == "IDEMIP_WCET_OUT" and os.path.isfile(rows):
            with open(rows, "rb") as handle:
                if struct.unpack("I", (handle.read(4) + b"\0" * 4)[:4])[0] == DIFFERENT:
                    return "%s: its calls differ from run to run" % name
    return ""


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("what", choices=("times", "turns"))
    parser.add_argument("build")
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 3))
    a = parser.parse_args()
    a.build = os.path.abspath(a.build)
    timed = a.what == "times"
    folder = os.path.join(a.build, "wcet", "out") if timed else os.path.join(a.build, "turns")
    os.makedirs(folder, exist_ok=True)
    for old in glob.glob(os.path.join(folder, "*")):
        os.remove(old)
    some = programs(a.build)
    # The calls from a test, and then the calls from one unit to another.
    kinds = [("", {}), (NESTED, {"IDEMIP_WCET_NESTED": "1"})] if timed else [(".turns", {})]
    words = (a.runs, "IDEMIP_WCET_OUT") if timed else (1, "IDEMIP_WCET_TURNS")
    # The longest programs start first, so that no processor waits for one of them at the end.
    some.sort(key=lambda item: item[0] not in SLOWEST)
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        ends = [pool.submit(one, item, words[0], words[1], folder, end, more) for end, more in kinds for item in some]
        bad = [text for text in [task.result() for task in ends] if text]
    if not timed:
        # Each size of a span of MMgr, against the ceilings that the bounds have for it.
        done = subprocess.run([os.path.join(a.build, "test", "wcet_spans")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=600, check=False)
        print(done.stdout.decode("utf-8", "replace").strip())
        bad += ["wcet_spans: exit %d" % done.returncode] if done.returncode else []
    if timed:
        # The chunks go last and alone, so that no other program shares the processor.
        chunks = os.path.join(a.build, "test", "wcet_chunks")
        if os.path.isfile(chunks):
            env = dict(os.environ, IDEMIP_WCET_CHUNKS=os.path.join(a.build, "wcet", "chunks.txt"))
            code = subprocess.run([chunks], env=env, stdin=subprocess.DEVNULL, timeout=600, check=False).returncode
            bad += ["wcet_chunks: exit %d" % code] if code else []
        with open(os.path.join(a.build, "wcet", "machine.txt"), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(machine() + "\n")
        for name in glob.glob(os.path.join(folder, "*.calls")):
            os.remove(name)
    print("\n".join(bad + ["%d programs, %d with no result" % (len(some), len(bad))]))
    return 1 if bad or not some else 0


if __name__ == "__main__":
    sys.exit(main())
