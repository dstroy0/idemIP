#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The version of each tool of another party that a job of CI has, in the record of the run.

    python tools/dev_env/versions.py             the tools of this machine, and the same rows in the summary of a job
    python tools/dev_env/versions.py --check     each job of .github/workflows has the step that runs this

A result of a job is the result of the tools that it had. The machines of GitHub change with no commit of this tree, so the
record of the run is the one place that can say which compiler made a result.
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STEP = "python3 tools/dev_env/versions.py"
TOOLS = ("gcc", "gcc-14", "gcc-16", "clang", "clang-19", "clang-22", "arm-linux-gnueabihf-gcc", "powerpc-linux-gnu-gcc",
         "s390x-linux-gnu-gcc", "qemu-arm", "qemu-ppc", "qemu-s390x", "ld", "objdump", "llvm-objdump", "gcov",
         "gcov-14", "gcovr", "cmake", "ctest", "ninja", "python3", "ruby", "lean", "lake", "gpg", "openssl", "git")
# These programs have another word for the question.
ASKED = {"openssl": "version"}
JOB = re.compile(r"^  ([\w-]+):[ \t]*$", re.M)
NUMBER = re.compile(r"\d+\.\d+")


def version(name):
    """The line of a tool that has its version, or an empty text where the machine does not have the tool."""
    path = shutil.which(name)
    if not path:
        return ""
    done = subprocess.run([path, ASKED.get(name, "--version")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    lines = [line.strip() for line in done.stdout.decode("utf-8", "replace").splitlines() if NUMBER.search(line)]
    return lines[0] if lines else "it gives no version"


def jobs(text):
    """Each job of a workflow, and its lines."""
    text = text.replace("\r\n", "\n")
    inside = text[re.search(r"^jobs:[ \t]*$", text, re.M).end():]
    found = list(JOB.finditer(inside))
    return [(one.group(1), inside[one.end():after.start() if after else len(inside)]) for one, after in zip(found, found[1:] + [None])]


def missing(root):
    """What is wrong with the workflows: each job that has steps and does not record its tools."""
    names = sorted(glob.glob(os.path.join(root, ".github", "workflows", "*.yml")))
    out, count = [], 0
    for name in names:
        with open(name, encoding="utf-8") as handle:
            text = handle.read()
        for job, lines in jobs(text):
            count += 1
            # A job that checks out no tree has no compiler of this tree, and it cannot run the script.
            if "actions/checkout@" in lines and STEP not in lines:
                out.append("%s: the job %s does not record its tools: %s" % (os.path.basename(name), job, STEP))
    return out if count else ["%s has no job" % os.path.join(root, ".github", "workflows")]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true")
    if parser.parse_args().check:
        wrong = missing(ROOT)
        print("\n".join(wrong) if wrong else "each job records its tools")
        return 1 if wrong else 0
    rows = [(name, text) for name, text in ((name, version(name)) for name in TOOLS) if text]
    print("\n".join("%-26s %s" % row for row in rows))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as handle:
            handle.write("| Tool | Version |\n| --- | --- |\n" + "".join("| `%s` | %s |\n" % (name, text.replace("|", " ")) for name, text in rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
