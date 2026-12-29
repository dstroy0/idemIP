#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""CodeQL as a gate: no alert is in this tree, and the analyzer finds the defects that it is there for.

    python test/analyzers/codeql.py alerts build/sarif                   each alert of an analysis stops the job
    python test/analyzers/codeql.py corpus cpp --codeql PATH             the analyzer against the known defects

`alerts` reads the SARIF files of an analysis. It fails for an alert, for a directory with no file, and for a file with no
query in it, because an analysis that did not run has no alert too.

`corpus` gives the files of test/analyzers/LANGUAGE to the analyzer, with the queries that CI has for this tree. The
analyzer must report each line with a `finds:` mark, by the name of its query, and no other line. A `silent:` mark has a
defect that a query does not see. The report then goes through `alerts`, which must stop at it.
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.join("test", "analyzers")
MARK = re.compile(r"\bfinds: (\S+)")
# The directory of each language, and the compiler where the analyzer needs a build.
LANGUAGES = {"cpp": "gcc -std=c11 -O0 -I%s -c defects.c -o defects.o" % os.path.join(ROOT, "deps", "embedded_types", "include"),
             "python": "", "actions": ""}


class Refused(Exception):
    """What stops the check, for the person."""


def reports(directory):
    """The parsed SARIF files below a directory."""
    names = sorted(glob.glob(os.path.join(directory, "**", "*.sarif"), recursive=True))
    if not names:
        raise Refused("%s has no SARIF file" % directory)
    out = []
    for name in names:
        with open(name, encoding="utf-8") as handle:
            out.append((name, json.load(handle)))
    return out


def rules(run):
    """The names of the queries that an analysis had."""
    tool = run["tool"]
    return {rule["id"] for part in [tool["driver"]] + tool.get("extensions", []) for rule in part.get("rules", [])}


def alerts(directory):
    """Each alert as (query, file, line, text)."""
    out = set()
    for name, report in reports(directory):
        for run in report["runs"]:
            if not rules(run):
                raise Refused("%s has an analysis with no query" % name)
            for result in run.get("results", []):
                place = result["locations"][0]["physicalLocation"]
                out.add((result["ruleId"], place["artifactLocation"]["uri"], place.get("region", {}).get("startLine", 1),
                         result["message"]["text"]))
    return sorted(out)


def marks(directory):
    """Each line with a `finds:` mark as (query, file, line)."""
    out = set()
    for folder, _, names in os.walk(directory):
        for name in names:
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    out |= {(query, os.path.relpath(path, directory).replace(os.sep, "/"), number) for query in MARK.findall(line)}
    if not out:
        raise Refused("%s has no `finds:` mark" % directory)
    return out


def compared(want, found):
    """What the analyzer missed, and what it reported with no mark."""
    return (["%s:%d: %s does not find this defect" % (path, line, query) for query, path, line in sorted(want - found)] +
            ["%s:%d: %s reports a line with no mark" % (path, line, query) for query, path, line in sorted(found - want)])


def analyzed(codeql, language, work):
    """The analysis of the corpus of a language. The report goes into work/sarif."""
    source, database, report = (os.path.join(work, name) for name in ("source", "database", "sarif"))
    shutil.copytree(os.path.join(ROOT, HERE, language), source)
    os.mkdir(report)
    build = ["--command=" + LANGUAGES[language]] if LANGUAGES[language] else []
    for step in ([codeql, "database", "create", database, "--language=" + language, "--source-root=" + source] + build,
                 [codeql, "database", "analyze", database, "--format=sarif-latest", "--threads=0",
                  "--output=" + os.path.join(report, language + ".sarif"),
                  "codeql/%s-queries:codeql-suites/%s-code-scanning.qls" % (language, language)]):
        done = subprocess.run(step, cwd=source, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if done.returncode != 0:
            raise Refused("%s stopped:\n%s" % (" ".join(step[1:3]), done.stdout.decode("utf-8", "replace")[-3000:]))
    return report


def corpus(codeql, language):
    want = marks(os.path.join(ROOT, HERE, language))
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as work:
        found = alerts(analyzed(codeql, language, work))
    wrong = compared(want, {(query, path, line) for query, path, line, _ in found})
    for line in wrong:
        print(line)
    if not said(found):
        wrong.append("the gate")
        print("the gate does not stop at the report of the corpus")
    print("%s: %d defects, %d faults" % (language, len(want), len(wrong)))
    return 1 if wrong else 0


def said(found):
    """Print each alert, and give the exit code of the gate."""
    for query, path, line, text in found:
        print("%s:%d: %s: %s" % (path, line, query, text.replace("\n", " ")))
    print("%d alerts" % len(found))
    return 1 if found else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    part = parser.add_subparsers(dest="part", required=True)
    one = part.add_parser("alerts")
    one.add_argument("directory")
    one = part.add_parser("corpus")
    one.add_argument("language", choices=sorted(LANGUAGES))
    one.add_argument("--codeql", required=True)
    asked = parser.parse_args()
    try:
        return said(alerts(asked.directory)) if asked.part == "alerts" else corpus(asked.codeql, asked.language)
    except Refused as why:
        print(why)
        return 1


if __name__ == "__main__":
    sys.exit(main())
