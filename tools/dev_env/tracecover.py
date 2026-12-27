# idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""What each linked case enters when it runs alone, and the branches that the suites take in each function.

The coverage build has IDEMIP_CASE_SELECT on, so IDEMIP_CASE names the one case that a suite runs. GCOV_PREFIX puts the
counts of that run in a directory of their own, and gcov reads them there. The branches come from gcovr over the counts
of the complete run of ctest, which goes first. gcovr obeys the exclusion marks of the source.

gcov also names each function that it knows. A linked function that tracecode.py places on other lines than gcov does
stops the tool, because a wrong place would give a wrong hash. tracematrix.py --cover uses this.
"""
import collections
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import threading

# test/acvp/acvp.py says this at the end of the vectors of one operation.
VECTORS = re.compile(r"^[1-9]\d* checks, 0 failed\s*$", re.M)
RAN_ONE = re.compile(r"^1 Tests 0 Failures 0 Ignored\s*$", re.M)


# The limit in seconds of a run that no fault can make endless. A signature of SLH-DSA with coverage takes minutes on a
# machine that has other work.
WHOLE_S = 1200


def slow_first(names):
    """The cases with the vectors of NIST at the start: a long one that starts last keeps each other processor idle."""
    return sorted(names, key=lambda name: (not name.startswith("acvp_run."), "slh_dsa" not in name, name))


def passed(suite, code, text):
    """Whether the output says that exactly one case ran, and passed. A name that no suite has gives "0 Tests ... OK"."""
    return code == 0 and (VECTORS if suite == "acvp_run" else RAN_ONE).search(text) is not None


def state(suite, code, text):
    """passed, failed, or not run: the build has a feature that replaces what the case tests, and the suite says so."""
    if passed(suite, code, text):
        return "passed"
    return "not run" if code == 0 and suite != "acvp_run" else "failed"


def run_case(build, name, extra=None, seconds=60):
    """(state of the case, its output). The case fails where it runs longer than @p seconds."""
    suite, case = name.split(".", 1)
    environment = dict(os.environ, IDEMIP_CASE=case, **(extra or {}))
    # A fault can make a loop endless, so each case has a limit. A limit that a good case can pass reports a failure
    # that is none, and a fault that no case found.
    limit = WHOLE_S if suite == "acvp_run" else seconds
    command = [os.path.join(build, "test", suite)]
    if suite == "acvp_run":
        command = [sys.executable, "test/acvp/acvp.py", "--first", "--only", case, "--program", command[0]]
    try:
        done = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=limit)
    except (OSError, subprocess.TimeoutExpired) as why:
        return "failed", str(why)
    text = done.stdout.decode("utf-8", "replace")
    return state(suite, done.returncode, text), text


def counts_of(build, root, name, wanted):
    """The items that one case enters, or None where it did not run. @p wanted is the paths of the linked files."""
    build = os.path.abspath(build)
    prefix = os.path.join(build, "trace", name)
    shutil.rmtree(prefix, ignore_errors=True)
    try:
        # No fault is in this build, and a case of the cryptography runs for many seconds with the counts of gcov.
        how, text = run_case(build, name, {"GCOV_PREFIX": prefix, "GCOV_PREFIX_STRIP": "0"}, WHOLE_S)
        if how == "failed":
            raise SystemExit("%s failed in %s:\n%s" % (name, build, text[-400:]))
        if how != "passed":
            return None
        files = []
        for base, _, names in os.walk(prefix):
            for one in names:
                at = os.path.join(base, one)
                source = at[len(prefix) :]
                # A function of a header is in the object of each file that includes it, so each object can have it.
                if one.endswith(".gcda") and (wanted["header"] or any(source.endswith("/" + w + ".gcda") for w in wanted["files"])):
                    os.symlink(source[:-5] + ".gcno", at[:-5] + ".gcno")
                    files.append(at)
        entered = set()
        if files:
            done = subprocess.run(["gcov", "--json-format", "--stdout"] + files, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, cwd=prefix)
            if done.returncode:
                raise SystemExit("gcov ends with %d for %s in %s: %s" % (done.returncode, name, build, done.stderr.decode("utf-8", "replace")[-400:]))
            for line in done.stdout.splitlines():
                if line.strip():
                    entered |= functions_in(json.loads(line), root)
        return entered
    finally:
        shutil.rmtree(prefix, ignore_errors=True)


def functions_in(report, root):
    """(path, name) of each function with a count above zero in one report of gcov."""
    out = set()
    base = report.get("current_working_directory", "")
    for one in report["files"]:
        path = os.path.relpath(os.path.join(base, one["file"]), root).replace(os.sep, "/")
        out |= {"%s:%s" % (path, f["name"]) for f in one["functions"] if f["execution_count"] > 0}
    return out


# gcovr writes its files in the directory that it runs in, so two of them cannot run in one tree.
ONE_GCOVR = threading.Lock()


def report_of(build, root):
    """The JSON report of gcovr over @p build. The vectors run a function more than 2^32 times, and gcovr takes such a
    count for a fault of gcov, so its threshold is off."""
    command = ["gcovr", "--merge-mode-functions=separate", "--gcov-suspicious-hits-threshold=0", "--root", root]
    command += ["--filter", "src/", "--json", "-", build]
    with ONE_GCOVR:
        whole = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, cwd=root)
    if whole.returncode != 0:
        raise SystemExit("gcovr: exit %d: %s" % (whole.returncode, whole.stderr.decode("utf-8", "replace").strip()))
    return json.loads(whole.stdout)


def branches(build, root, matrix, items):
    """[taken, total] of the branches of each linked function, from the counts of the complete run."""
    report = report_of(build, root)
    out = {}
    for one in report["files"]:
        path = one["file"]
        unit = matrix.tree.units.get(path)
        if unit is None:
            continue
        spans = collections.defaultdict(list)
        for item in unit.items:
            if item.kind == "function":
                spans[item.name].append((item.first, item.last))
        for f in one["functions"]:
            ident = "%s:%s" % (path, f["name"])
            if ident in items and not any(first <= f["lineno"] <= last for first, last in spans[f["name"]]):
                raise SystemExit("%s: gcov has it at line %d, and tracecode.py does not" % (ident, f["lineno"]))
        for line in one["lines"]:
            ident = "%s:%s" % (path, line.get("function_name"))
            if ident not in items or line.get("gcovr/excluded"):
                continue
            pair = out.setdefault(ident, [0, 0])
            for branch in line["branches"]:
                if not branch.get("gcovr/excluded"):
                    pair[0] += 1 if branch["count"] > 0 else 0
                    pair[1] += 1
    return out


def merged(parts):
    """The measurements of more than one build as one. A function has the counts of the build that takes most of it."""
    entered, functions = collections.defaultdict(set), {}
    for part in parts:
        for name, items in part["entered"].items():
            entered[name] |= set(items)
        for item, (taken, total) in part["functions"].items():
            old = functions.get(item)
            if old is None or taken * old[1] > old[0] * total:
                functions[item] = [taken, total]
    return {"entered": {name: sorted(items) for name, items in entered.items()}, "functions": functions}


def measure(matrix, builds):
    """The measurement of each build in @p builds, as one."""
    with concurrent.futures.ThreadPoolExecutor(len(builds)) as pool:
        share = max(1, (os.cpu_count() or 4) // len(builds))
        return merged(list(pool.map(lambda build: measure_one(matrix, build, share), builds)))


def measure_one(matrix, build, workers):
    """{"entered": {case: [items]}, "functions": {item: [taken, total]}} for the traced clauses of @p matrix."""
    root = os.getcwd()
    os.environ.setdefault("IDEMIP_ACVP_CACHE", os.path.join(os.path.abspath(build), "acvp"))
    wanted = collections.defaultdict(lambda: {"files": set(), "header": False})
    items = set()
    for row in matrix.rows.values():
        if matrix.decision(row) != "traced":
            continue
        code = matrix.tree.executes(row.code)
        items.update(code)
        for name in row.evidence:
            if name.startswith("lean:"):
                continue
            for item in code:
                path = item.rpartition(":")[0]
                wanted[name]["files"].add(path)
                wanted[name]["header"] = wanted[name]["header"] or path.endswith(".h")
    entered = {}
    order = slow_first(wanted)
    alone = os.path.join(os.path.abspath(build), "trace")
    # gcovr reads each count below the build, so none of a single case can be there. It takes seconds and a case can take
    # minutes, so it goes first.
    shutil.rmtree(alone, ignore_errors=True)
    functions = branches(build, root, matrix, items)
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        for name, found in zip(order, pool.map(lambda n: counts_of(build, root, n, wanted[n]), order)):
            if found is not None:
                entered[name] = sorted(found & items)
    shutil.rmtree(alone, ignore_errors=True)
    return {"entered": entered, "functions": functions}
