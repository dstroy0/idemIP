#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Whether the library compiles with one feature off and all others on.

A build with every feature on, and one with every feature off, do not show a function that one #if holds and code
outside that #if calls. Only a build with that one feature off shows it. For each option IDEMIP_ENABLE_ of
CMakeLists.txt, this tool has CMake configure a build with that option off, and the compiler then checks each file
of src/. It makes no object file, so it does not link. A feature that needs the one that is off goes off with it, as
add_child_option says. The matrix of capabilities.yml builds each legal set of the capabilities (ETHERNET, IPV4, IPV6,
TCP, UDP), and this tool has each of them off alone.

CMakeLists.txt leaves a file out where its feature is off. Another build tool can compile each file of src/ and have the
switches alone, so a file that the build does not name must compile too. It takes the options of the files that the
build names.

    python tools/dev_env/eachoff.py build/each
    python tools/dev_env/eachoff.py build/each --only IDEMIP_ENABLE_TCP_AO

An argument that this tool does not know goes to CMake. Exits nonzero where a configure step fails or a file does not
compile, so CI can run it as a gate.
"""
import argparse
import concurrent.futures
import glob
import json
import os
import re
import shlex
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT_OPTION = re.compile(r"^add_root_option\((IDEMIP_ENABLE_[A-Z0-9_]+)", re.M)
OPTION = re.compile(r"^(?:option|add_child_option)\((IDEMIP_ENABLE_[A-Z0-9_]+)", re.M)
# A feature, and the parents of which it needs one. A feature that needs two of them has two calls.
CHILD = re.compile(r'^add_child_option\((IDEMIP_ENABLE_\w+) "[^"]*" \S+\s+"[^"]*"\s+([^)]+)\)', re.M)
# A feature that is off leaves some helpers with no caller, and that is no defect of the build.
CHECK = ["-fsyntax-only", "-Werror", "-Wno-error=unused-function", "-Wno-error=unused-variable"]


def off_with(feature, needs):
    """@p feature, and each feature that has no parent where it is off. @p needs has the pairs of CHILD."""
    off = {feature}
    while True:
        more = {child for child, parents in needs if child not in off and off.issuperset(parents)}
        if not more:
            return sorted(off)
        off |= more


def run(words, directory):
    """(exit code, output) of one program."""
    done = subprocess.run(words, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return done.returncode, done.stdout.decode("utf-8", "replace")


def configure(directory, more):
    """What CMake says where it does not configure @p directory, or nothing."""
    code, text = run(["cmake", "-S", ROOT, "-B", directory, "-DBUILD_TESTING=OFF", "-DIDEMIP_LTO=OFF"] + more, ROOT)
    return "" if code == 0 else "\n    ".join(text.strip().splitlines()[-5:])


def commands(directory):
    """(path, words, directory) of each file of src/, with no output file. The build has no command for a file that it leaves out."""
    with open(os.path.join(directory, "compile_commands.json"), encoding="utf-8") as handle:
        whole = json.load(handle)
    out = []
    for one in whole:
        path = os.path.relpath(os.path.join(one["directory"], one["file"]), ROOT).replace(os.sep, "/")
        words = shlex.split(one["command"])
        if not path.startswith("src/") or "/idemip.dir/" not in "/" + words[words.index("-o") + 1]:
            continue
        kept = []
        skip = False
        for word in words:
            if skip:
                skip = False
            elif word in ("-o", "-MF", "-MT"):
                skip = True
            elif word not in ("-c", "-MD"):
                kept.append(word)
        out.append((path, kept, one["directory"], one["file"]))
    named = {path for path, _, _, _ in out}
    left = {one.replace(os.sep, "/") for one in glob.glob("src/**/*.c", root_dir=ROOT, recursive=True)} - named
    pattern = next(((words, where, source) for _, words, where, source in out if source in words), None)
    if left and not pattern:
        raise SystemExit("%s has no command that this tool can read" % directory)
    whole = [(path, words, where) for path, words, where, _ in out]
    for path in sorted(left):
        words, where, source = pattern
        whole.append((path, [os.path.join(ROOT, path) if word == source else word for word in words], where))
    return whole


def check(job):
    """What the compiler says of one file with one feature off, or nothing where it compiles."""
    feature, (path, words, directory) = job
    code, text = run(words + CHECK, directory)
    if code == 0:
        return ""
    lines = [line for line in text.splitlines() if "error:" in line]
    return "%s off: %s\n    %s" % (feature, path, "\n    ".join(lines[:3]))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("directory", help="where the builds go")
    parser.add_argument("--only", action="append", metavar="FEATURE", help="check this feature alone")
    args, more = parser.parse_known_args()
    with open(os.path.join(ROOT, "CMakeLists.txt"), encoding="utf-8") as handle:
        text = handle.read()
    features = list(dict.fromkeys(ROOT_OPTION.findall(text) + OPTION.findall(text)))
    needs = [(child, parents.split()) for child, parents in CHILD.findall(text)]
    if len(needs) != len(re.findall(r"^add_child_option\(", text, re.M)):
        raise SystemExit("CMakeLists.txt has an add_child_option that this tool cannot read")
    unknown = sorted(set(args.only or []) - set(features))
    if unknown or not features:
        raise SystemExit("CMakeLists.txt has no such option: %s" % (", ".join(unknown) or "IDEMIP_ENABLE_"))
    features = args.only or features

    # The first build gets the dependencies, and the others then use them where they are.
    at = os.path.abspath(args.directory)
    said = configure(os.path.join(at, "all"), more)
    if said:
        raise SystemExit("the build with each feature on: CMake fails\n    %s" % said)
    more = more + ["-DFETCHCONTENT_FULLY_DISCONNECTED=ON"]
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        def without(one):
            return configure(os.path.join(at, one), more + ["-D%s=OFF" % each for each in off_with(one, needs)])

        said = list(pool.map(without, features))
        bad = ["%s off: CMake fails\n    %s" % pair for pair in zip(features, said) if pair[1]]
        jobs = []
        for feature, text in zip(features, said):
            files = [] if text else commands(os.path.join(at, feature))
            if not text and not any("-D%s=0" % feature in words for _, words, _ in files):
                bad.append("%s off: no file of src/ has the feature off" % feature)
            jobs += [(feature, one) for one in files]
        bad += [text for text in pool.map(check, jobs) if text]
    print("\n".join(bad + ["%d features, %d compiles, %d failures" % (len(features), len(jobs), len(bad))]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
