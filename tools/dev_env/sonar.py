#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""What SonarCloud says of the main branch. The workflow SonarCloud.yml does the scan, and this file reads its result.

    python tools/dev_env/sonar.py            the gate, the measures, the open issues and the hotspots with no review
    python tools/dev_env/sonar.py gaps       each file with a line or a branch that no case takes, or a duplicated line
    python tools/dev_env/sonar.py copies     each block that is in more than one place

The token is SONAR_TOKEN of the environment, or the file build/sonar/cloud_token. A public project answers with no token.
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVER = "https://sonarcloud.io/api/"
PAGE = 500
MEASURES = ("coverage,line_coverage,branch_coverage,uncovered_lines,uncovered_conditions,duplicated_lines_density,bugs,"
            "vulnerabilities,code_smells,security_hotspots,reliability_rating,security_rating,sqale_rating")
GAPS = ("uncovered_lines", "uncovered_conditions", "duplicated_lines")


def project(root=ROOT):
    with open(os.path.join(root, "sonar-project.properties"), encoding="utf-8") as handle:
        return re.search(r"^sonar\.projectKey=(\S+)", handle.read(), re.M).group(1)


def headers(root=ROOT):
    token = os.environ.get("SONAR_TOKEN", "")
    path = os.path.join(root, "build", "sonar", "cloud_token")
    if not token and os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            token = handle.read().strip()
    return {"Authorization": "Basic " + base64.b64encode((token + ":").encode()).decode()} if token else {}


def get(path, **words):
    request = urllib.request.Request(SERVER + path + "?" + urllib.parse.urlencode(words), headers=headers())
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)


def pages(path, member, **words):
    """Each row of an answer that comes in pages."""
    number = 1
    while True:
        answer = get(path, ps=PAGE, p=number, **words)
        yield from answer[member]
        total = answer["paging"]["total"] if "paging" in answer else answer["total"]
        if number * PAGE >= total:
            return
        number += 1


def place(row):
    return "%s:%s" % (row["component"].split(":", 1)[1], row.get("line", "-"))


def state(key):
    """The lines of the report, and whether the gate is good and nothing is open."""
    gate = get("qualitygates/project_status", projectKey=key)["projectStatus"]
    lines = ["gate %s" % gate["status"]]
    lines += ["  %s %s %s" % (one["metricKey"], one["status"], one.get("actualValue")) for one in gate.get("conditions", [])]
    found = get("measures/component", component=key, metricKeys=MEASURES)["component"]["measures"]
    lines += ["%-28s %s" % (one["metric"], one.get("value")) for one in sorted(found, key=lambda one: one["metric"])]
    issues = list(pages("issues/search", "issues", componentKeys=key, issueStatuses="OPEN,CONFIRMED"))
    spots = list(pages("hotspots/search", "hotspots", projectKey=key, status="TO_REVIEW"))
    lines += ["open issues %d" % len(issues)] + ["  %s %s %s" % (one["rule"], place(one), one["message"]) for one in issues]
    lines += ["hotspots with no review %d" % len(spots)]
    lines += ["  %s %s %s" % (one["ruleKey"], place(one), one["message"]) for one in spots]
    return lines, gate["status"] == "OK" and not issues and not spots


def gap_rows(key):
    """The path of each file with a gap, and its three counts."""
    rows = []
    for one in pages("measures/component_tree", "components", component=key, qualifiers="FIL", metricKeys=",".join(GAPS)):
        values = {row["metric"]: int(float(row.get("value", "0"))) for row in one["measures"]}
        if any(values.values()):
            rows.append((one["path"], [values.get(name, 0) for name in GAPS]))
    return sorted(rows)


def gaps(key):
    rows = gap_rows(key)
    return ["%-60s lines %d, conditions %d, duplicated %d" % (path, *counts) for path, counts in rows], not rows


def copies(key):
    blocks = set()
    for path, counts in gap_rows(key):
        if counts[2]:
            answer = get("duplications/show", key=key + ":" + path)
            names = {ref: one["name"] for ref, one in answer["files"].items()}
            for group in answer["duplications"]:
                blocks.add("  ".join(sorted("%s:%d-%d" % (names[one["_ref"]], one["from"], one["from"] + one["size"] - 1)
                                            for one in group["blocks"])))
    return sorted(blocks), not blocks


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", nargs="?", choices=("state", "gaps", "copies"), default="state")
    what = {"state": state, "gaps": gaps, "copies": copies}[ap.parse_args().what]
    try:
        lines, clean = what(project())
    except urllib.error.URLError as why:
        print("SonarCloud gave no answer: %s" % why)
        return 2
    print("\n".join(lines) if lines else "nothing")
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
