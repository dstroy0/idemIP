# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The builds and the checks of the tree, as commands of test/harness.py.

Each build works on a copy of the tree, because a build writes the Unity runners into the tree that it builds. Two builds
of one tree at the same time write the same files. The copies and the builds are in build/harness, or in --root. A root
on the file system of Linux is much faster under WSL than one on a Windows drive.
"""
import collections
import concurrent.futures
import difflib
import filecmp
import json
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNER = "unity_runner.c"
WARNINGS = "CMAKE_C_FLAGS=-Werror -Wno-error=unused-function -Wno-error=unused-variable"
CAPABILITIES = ("IPV4", "IPV6", "TCP", "UDP")
OPTION = re.compile(r"^(?:option|add_child_option)\((IDEMIP_ENABLE_[A-Z0-9_]+)", re.M)
MATRIX = re.compile(r'\{ tag: ([a-z0-9-]+), *ipv4: "(\w+)", *ipv6: "(\w+)", *tcp: "(\w+)", *udp: "(\w+)" *\}')
REASON = re.compile(r"error:|undefined reference|:FAIL|\*\*\*(?:Failed|Timeout|Exception)|ERROR: |runtime error|tests passed")
# RFC 6675, RFC 5681 and the lists of a server do not run where a later method takes their place.
OLDER = ["IDEMIP_ENABLE_TCP_RACK=OFF", "IDEMIP_ENABLE_TCP_CUBIC=OFF", "IDEMIP_ENABLE_TCP_FASTOPEN=OFF"]
FAULTS = ["CMAKE_BUILD_TYPE=Debug", "IDEMIP_CASE_SELECT=ON", "IDEMIP_LTO=OFF"]
# The sanitizers, and the suites of the defects that only they show: a read past the end of an object changes no result.
SANITIZED = "CMAKE_C_FLAGS=-O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
SANITIZED_SUITES = ["test_dslite_if", "test_forward", "test_querier"]
# The builds that `verify` compares: the name, the compiler, the flags, LTO, and more options. A header of the kernel is at
# another place for 32 bits, and the last flag has it.
VERIFIED = (
    ("gcc", "gcc", "-g", False, []),
    ("gcc-m32", "gcc", "-g -m32 -fno-pic -no-pie -idirafter /usr/include/x86_64-linux-gnu", False, []),
    ("gcc-lto", "gcc", "-g", True, []),
    ("gcc-older", "gcc", "-g", False, OLDER),
    ("clang", "clang", "-g", False, []),
    ("clang-lto", "clang", "-g", True, []),
    ("clang-older", "clang", "-g", False, OLDER),
)
# The targets whose programs run in an emulator: the name of the set, the start of the names of the compiler and of the
# emulator, and the flags. Thumb-2 has words of 32 bits with the low octet first. The other two have the high octet first,
# with 32 and with 64 bits. A program has its C library inside, so the emulator needs no other file.
TARGETS = (
    ("thumb2", "arm-linux-gnueabihf", "arm", "-mthumb"),
    ("powerpc", "powerpc-linux-gnu", "ppc", ""),
    ("s390x", "s390x-linux-gnu", "s390x", ""),
)
CHECKS = (
    ("suites", ["test/harness.py", "suites", "--strict"]),
    ("harness", ["test/harness_test.py"]),
    ("guards", ["tools/dev_env/guards.py"]),
    ("counters", ["tools/dev_env/counters.py"]),
    ("deadstate", ["tools/dev_env/deadstate.py"]),
    ("entries", ["test/unwired_entries.py"]),
    ("marks", ["tools/dev_env/marks.py"]),
    ("wcet", ["tools/dev_env/wcet.py", "--check"]),
    ("wcet cases", ["test/wcet/wcet_test.py"]),
    ("coupling cases", ["test/coupling/coupling_test.py"]),
    ("defects", ["tools/dev_env/regress.py"]),
    ("quotations", ["tools/dev_env/rfc.py", "--audit"]),
    ("secrets", ["tools/dev_env/secrets_scan.py"]),
    ("traceability", ["tools/dev_env/tracematrix.py", "--check"]),
    ("traceability cases", ["test/tracematrix_test.py"]),
    ("behavior", ["tools/dev_env/behavior.py", "--check"]),
    ("behavior cases", ["test/behavior_test.py"]),
    ("vector cases", ["test/acvp_test.py"]),
    ("crypto tables", ["tools/crypto/test_gen_crypto_vectors.py"]),
    ("crypto sources", ["tools/crypto/test_curate_crypto_vectors.py"]),
    ("verify cases", ["test/verify/verify_test.py"]),
    ("analyzer cases", ["test/analyzers/codeql_test.py"]),
    ("tool versions", ["tools/dev_env/versions.py", "--check"]),
    ("version cases", ["test/analyzers/versions_test.py"]),
)

Result = collections.namedtuple("Result", "name passed step lines seconds")


class Refused(Exception):
    """What a command cannot do, for the person."""


def text_of(path):
    with open(path, encoding="utf-8", errors="replace", newline="") as handle:
        return handle.read()


def build_sets():
    """Each set that `build` knows, and its CMake definitions."""
    text = text_of(os.path.join(ROOT, ".github", "workflows", "capabilities.yml"))
    sets = {}
    for tag, *values in MATRIX.findall(text):
        sets[tag] = ["IDEMIP_ENABLE_%s=%s" % pair for pair in zip(CAPABILITIES, values)]
    sets["all"].append("IDEMIP_CRYPTO_ALL=ON")
    keep = {"IDEMIP_ENABLE_" + one for one in CAPABILITIES + ("ETHERNET",)}
    options = OPTION.findall(text_of(os.path.join(ROOT, "CMakeLists.txt")))
    sets["features-off"] = sorted({one + "=OFF" for one in options if one not in keep})
    for bits in ("16", "32", "64"):
        sets["word-" + bits] = ["IDEMIP_WORD_BITS=" + bits, "IDEMIP_CRYPTO_ALL=ON"]
    for name, bits in (("sanitizers", "32"), ("sanitizers-64", "64")):
        sets[name] = ["CMAKE_BUILD_TYPE=Debug", "IDEMIP_LTO=OFF", "IDEMIP_CRYPTO_ALL=ON", "IDEMIP_WORD_BITS=" + bits, SANITIZED]
    for name, compiler, emulator, flags in TARGETS:
        sets["target-" + name] = ["CMAKE_SYSTEM_NAME=Linux", "CMAKE_SYSTEM_PROCESSOR=" + name, "CMAKE_C_COMPILER=%s-gcc" % compiler,
                                  "CMAKE_C_FLAGS=" + flags, "CMAKE_EXE_LINKER_FLAGS=-static",
                                  "CMAKE_CROSSCOMPILING_EMULATOR=qemu-" + emulator, "IDEMIP_LTO=OFF", "IDEMIP_CRYPTO_ALL=ON"]
    for kind in ("Debug", "Release"):
        sets["constant-time-" + kind.lower()] = ["CMAKE_C_COMPILER=clang", "CMAKE_BUILD_TYPE=" + kind,
                                                 "IDEMIP_CONSTANT_TIME=ON", "IDEMIP_CRYPTO_ALL=ON"]
    return sets


def files_of(root):
    """The files of a tree with no build, no repository of git and no runner."""
    out = set()
    for where, folders, names in os.walk(root):
        top = os.path.samefile(where, root)
        folders[:] = [one for one in folders if one not in (".git", "__pycache__", ".lake")
                      and not (top and (one == "build" or one.startswith("build-")))]
        for name in names:
            if name not in (".git", RUNNER):
                out.add(os.path.relpath(os.path.join(where, name), root).replace(os.sep, "/"))
    return out


def mirror(source, target):
    """Make @p target the same as @p source. A file with the same content keeps its time, so Ninja does not build it."""
    inside = os.path.relpath(os.path.abspath(target), os.path.abspath(source)).replace(os.sep, "/")
    if inside == "." or (not inside.startswith("..") and not os.path.isabs(inside) and not inside.startswith("build")):
        raise Refused("%s is in the tree that it copies" % target)
    os.makedirs(target, exist_ok=True)
    wanted = files_of(source)

    def copy(name):
        old, new = os.path.join(source, name), os.path.join(target, name)
        if os.path.isfile(new) and os.path.getsize(old) == os.path.getsize(new) and filecmp.cmp(old, new, shallow=False):
            return
        os.makedirs(os.path.dirname(new), exist_ok=True)
        shutil.copyfile(old, new)

    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        list(pool.map(copy, sorted(wanted)))
    for name in files_of(target) - wanted:
        os.remove(os.path.join(target, name))
    # files_of leaves the runners out, because a build writes them. One whose suite is gone has no file beside it.
    for where, _, names in os.walk(os.path.join(target, "test")):
        suite = os.path.join(source, os.path.relpath(where, target))
        if RUNNER in names and not (os.path.isdir(suite) and os.listdir(suite)):
            os.remove(os.path.join(where, RUNNER))


def runners_back(copy, source):
    """Put each runner that the build of @p copy changed into @p source, and return their names."""
    changed = []
    for where, _, names in os.walk(os.path.join(copy, "test")):
        if RUNNER in names:
            name = os.path.relpath(os.path.join(where, RUNNER), copy).replace(os.sep, "/")
            new, old = text_of(os.path.join(copy, name)), os.path.join(source, name)
            if not os.path.isfile(old) or text_of(old).replace("\r\n", "\n") != new.replace("\r\n", "\n"):
                with open(old, "w", encoding="utf-8", newline="") as handle:
                    handle.write(new)
                changed.append(name)
    return sorted(changed)


def reasons(text):
    """The lines of a log that say why a step failed, each one time."""
    return list(dict.fromkeys(line.strip()[:240] for line in text.splitlines() if REASON.search(line)))


def logged(command, where, log):
    """The exit code of a program, whose output goes to the end of @p log."""
    with open(log, "a", encoding="utf-8") as handle:
        handle.write("$ %s\n" % " ".join(command))
        handle.flush()
        return subprocess.run(command, cwd=where, stdout=handle, stderr=subprocess.STDOUT, check=False).returncode


CRYPTO = re.compile(r'(?:option|add_child_option)\((IDEMIP_ENABLE_\w+) "[^"]*" \$\{IDEMIP_CRYPTO_ALL\}')


def lost(cache, defines, options):
    """The options that a build asked for and does not have. CMake forgets them, with no word, where the name of the compiler
    is not the one of its cache: it begins again, and each option gets its default ahead of the value of the command."""
    if "IDEMIP_CRYPTO_ALL=ON" not in defines:
        return []
    asked = {one.split("=")[0] for one in defines}
    off = set(re.findall(r"^(IDEMIP_ENABLE_\w+):BOOL=OFF", cache, re.M))
    return sorted((off & set(CRYPTO.findall(options))) - asked)


def whole_names(defines):
    """The definitions with the path of the compiler, which is what the cache of CMake has for it."""
    head = "CMAKE_C_COMPILER="
    return [head + (shutil.which(one[len(head):]) or one[len(head):]) if one.startswith(head) else one for one in defines]


def configured(command, defines, tree, out, log):
    """The exit code of the configure. A tree that lost an option goes away, and the configure begins with nothing."""
    code = logged(command, tree, log)
    cache = os.path.join(tree, out, "CMakeCache.txt")
    if code == 0 and os.path.isfile(cache) and lost(text_of(cache), defines, text_of(os.path.join(tree, "CMakeLists.txt"))):
        shutil.rmtree(os.path.join(tree, out))
        code = logged(command, tree, log)
    return code


def build_one(name, defines, tree, jobs, suites, out="build/all", tested=True):
    """Configure, build and test one set in @p tree. The first step that fails ends the set.

    None for @p suites is a set that has no test step, and so is one that is not @p tested.
    """
    begin = time.monotonic()
    log = os.path.join(tree, "build", name + ".log")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    with open(log, "w", encoding="utf-8"):
        pass
    defines = whole_names(defines)
    configure = ["cmake", "-S", ".", "-B", out, "-G", "Ninja"] + ["-D" + one for one in defines]
    build = ["cmake", "--build", out, "-j", str(jobs)]
    keep_on = ["--", "-k", "0"]
    test = ["ctest", "--test-dir", out, "--output-on-failure", "--timeout", "900", "-j", str(jobs)]
    if suites:
        build += ["--target"] + suites
        test += ["-R", "^(%s)$" % "|".join(suites), "--no-tests=error"]
    step = ""
    steps = (("configure", configure), ("build", build + keep_on), ("test", test))
    for step, command in steps[:2] if suites is None or not tested else steps:
        if (configured(command, defines, tree, out, log) if step == "configure" else logged(command, tree, log)) != 0:
            lines = reasons(text_of(log)) or text_of(log).splitlines()[-15:]
            return Result(name, False, step, lines[-25:] + ["log: " + log], time.monotonic() - begin)
    return Result(name, True, step, [one for one in reasons(text_of(log)) if "tests passed" in one], time.monotonic() - begin)


def report(result):
    print("%-22s %s  %4d s" % (result.name, "passed" if result.passed else "FAILED at " + result.step, result.seconds))
    for line in result.lines:
        print("    " + line)
    sys.stdout.flush()
    return result.passed


def first_copy(a):
    """The copy of the tree that each other copy comes from. One run of a command makes it one time."""
    first = os.path.join(os.path.abspath(a.root), "source")
    if not getattr(a, "is_copied", False):
        mirror(ROOT, first)
        a.is_copied = True
    return first


def copied(a, name):
    """A copy of the tree for one set, with the libraries that it builds on."""
    first = first_copy(a)
    tree = os.path.join(os.path.abspath(a.root), name)
    mirror(first, tree)
    return tree


def libraries(a):
    """The definitions that name the libraries, each in a copy. CMake gets embedded_types itself where it is not there."""
    base = os.path.abspath(a.libraries or ROOT)
    out = []
    for name, define in (("deps/mmgr", "IDEMIP_MMGR_DIR="), ("deps/embedded_types", "FETCHCONTENT_SOURCE_DIR_EMBEDDED_TYPES=")):
        path = os.path.join(base, name)
        if os.path.isfile(os.path.join(path, "CMakeLists.txt")):
            copy = os.path.join(os.path.abspath(a.root), "libraries", name)
            mirror(path, copy)
            out.append(define + copy.replace(os.sep, "/"))
        elif name == "deps/mmgr":
            raise Refused("deps/mmgr is empty: git submodule update --init")
    return out + ["FETCHCONTENT_UPDATES_DISCONNECTED=ON"] * (len(out) - 1)


def at_once(a, works):
    """The results of functions that run at the same time, each one printed at its end."""
    passed = True
    with concurrent.futures.ThreadPoolExecutor(a.parallel) as pool:
        for done in concurrent.futures.as_completed([pool.submit(one) for one in works]):
            passed = report(done.result()) and passed
    return passed


def largest_first(names, trees):
    """The sets in the order of their suites, the most first, so that no large set runs alone at the end.

    The last configure of a tree has the count. A set with no configure goes first, because its size is not known.
    """
    def size(name):
        path = os.path.join(trees[name], "build", "all", "test", "CTestTestfile.cmake")
        return text_of(path).count("add_test(") if os.path.isfile(path) else float("inf")

    return sorted(names, key=size, reverse=True)


def cmd_build(a):
    sets = build_sets()
    if a.list:
        for name, defines in sets.items():
            print("%-22s %s" % (name, " ".join(defines) if len(defines) < 7 else "%d options off" % len(defines)))
        return 0
    names = a.set or ["all"]
    unknown = [one for one in names if one not in sets]
    if unknown:
        raise Refused("no set has the name %s. `build --list` has each one" % ", ".join(unknown))
    more = libraries(a) + (a.define or [])
    label = "".join("+" + re.sub(r"\W+", "-", one.replace("IDEMIP_", "")) for one in a.define or [])[:80]
    jobs = max(1, (os.cpu_count() or 2) // min(a.parallel, len(names)))
    trees = {one: os.path.join(os.path.abspath(a.root), one + label) for one in names}
    first_copy(a)

    def work(name):
        copied(a, name + label)
        defines = sets[name]
        flags = [] if any(one.startswith(("CMAKE_C_FLAGS=", "CMAKE_C_COMPILER=")) for one in defines) else [WARNINGS, "IDEMIP_WERROR=ON"]
        return build_one(name + label, flags + defines + more, trees[name], jobs, a.suite or [])

    passed = at_once(a, [lambda name=one: work(name) for one in largest_first(names, trees)])
    if "all" in names and not a.suite and not label:
        for one in runners_back(trees["all"], ROOT):
            print("runner written: " + one)
    return 0 if passed else 1


def cmd_each(a):
    tree = copied(a, "each")
    command = [sys.executable, "tools/dev_env/eachoff.py", "build/each", "-G", "Ninja", "-DIDEMIP_CRYPTO_ALL=ON"]
    return subprocess.run(command + ["-D" + one for one in libraries(a)], cwd=tree, check=False).returncode


def uncovered(path, tree):
    """Each line of the report of gcovr with a line or a branch that no case takes, with its source."""
    out = []
    for part in re.split(r"(?=<file path=)", text_of(path))[1:]:
        name = re.search(r'path="([^"]+)"', part).group(1)
        source = text_of(os.path.join(tree, name)).split("\n")
        for number, taken, rest in re.findall(r'<lineToCover lineNumber="(\d+)" covered="(\w+)"([^>]*)/>', part):
            branch = re.search(r'branchesToCover="(\d+)" coveredBranches="(\d+)"', rest)
            if taken == "true" and (not branch or branch.group(1) == branch.group(2)):
                continue
            mark = "line" if taken != "true" else "%s/%s" % (branch.group(2), branch.group(1))
            out.append("%s:%s %s | %s" % (name, number, mark, source[int(number) - 1].strip()[:110]))
    return out


def cmd_coverage(a):
    tree = copied(a, "coverage")
    for where, _, names in os.walk(os.path.join(tree, "build")):
        for name in names:
            if name.endswith(".gcda"):
                os.remove(os.path.join(where, name))
    defines = ["IDEMIP_CRYPTO_ALL=ON", "IDEMIP_COVERAGE=ON"] + libraries(a) + (a.define or [])
    if not report(build_one("coverage", defines, tree, os.cpu_count() or 2, a.suite or [])):
        return 1
    xml = os.path.join(tree, "build", "coverage.xml")
    command = ["gcovr", "--merge-mode-functions=separate", "--gcov-suspicious-hits-threshold=0", "--root", ".", "--filter", "src/",
               "--sonarqube", xml, "--print-summary", "build/all"]
    if subprocess.run(command, cwd=tree, check=False).returncode != 0:
        print("gcovr failed")
        return 1
    lines = uncovered(xml, tree)
    print("\n".join(lines) if lines else "each line and each branch of src/ is covered")
    return 1 if lines else 0


# The branches of MMgr that no green suite can take, as its own coverage job names them.
APART = r".*(MMGR_ASSERT|embed_atomic_word_table\.store, EmbedAtomicWordStoreCfg, \.word = &series->closed,).*"
INCLUDED = ["gcovr", "--merge-mode-functions=separate", "--gcov-suspicious-hits-threshold=0", "--root", ".", "--filter", "src/",
            "--exclude-branches-by-pattern", APART, "--fail-under-line", "100", "--fail-under-branch", "99", "--print-summary", "build/cov"]


def cmd_included(a):
    """MMgr goes into each program of this library, so its suites run here too, at the commit that this tree has."""
    more = [one for one in libraries(a) if not one.startswith("IDEMIP_")]
    tree = os.path.join(os.path.abspath(a.root), "included")
    mirror(os.path.join(os.path.abspath(a.root), "libraries", "deps", "mmgr"), tree)
    for where, _, names in os.walk(os.path.join(tree, "build")):
        for name in names:
            if name.endswith(".gcda"):
                os.remove(os.path.join(where, name))
    # Its header takes always_inline off, so gcov counts the branches of the source and not those of each copy.
    flags = "--coverage -fprofile-update=atomic -O0 -g -include %s/test/support/coverage_inline.h" % tree.replace(os.sep, "/")
    defines = ["CMAKE_BUILD_TYPE=Debug", "MMGR_BUILD_TESTS=ON", "MMGR_LTO=OFF", "MMGR_MODULE_OPTIMIZE=OFF", "CMAKE_C_FLAGS=" + flags,
               "CMAKE_EXE_LINKER_FLAGS=--coverage"] + more
    # Some suites have many threads that wait for each other, so half of the processors run them.
    if not report(build_one("included", defines, tree, max(1, (os.cpu_count() or 2) // 2), [], "build/cov")):
        return 1
    return subprocess.run(INCLUDED, cwd=tree, check=False).returncode


def cmd_check(a):
    def work(name, words):
        begin = time.monotonic()
        done = subprocess.run([sys.executable] + words, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
                              env=dict(os.environ, PYTHONUTF8="1"))
        lines = [] if done.returncode == 0 else done.stdout.decode("utf-8", "replace").splitlines()[-a.lines:]
        return Result(name, done.returncode == 0, "exit %d" % done.returncode, lines, time.monotonic() - begin)

    chosen = [one for one in CHECKS if not a.name or one[0] in a.name]
    if a.name and len(chosen) != len(a.name):
        raise Refused("the checks are: " + ", ".join(one for one, _ in CHECKS))
    return 0 if at_once(a, [lambda one=one: work(*one) for one in chosen]) else 1


def git(*words):
    done = subprocess.run(["git"] + list(words), cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else ""


def without_layout(old, new):
    """@p new with each hunk of layout alone put back to its text in @p old. The branch markers of gcovr need their lines."""
    def squash(lines):
        return "".join("".join(line.rstrip().removesuffix("\\").split()) for line in lines)

    before, after = old.splitlines(keepends=True), new.splitlines(keepends=True)
    out = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, before, after, autojunk=False).get_opcodes():
        same = tag == "replace" and squash(before[i1:i2]) == squash(after[j1:j2])
        out += before[i1:i2] if same else after[j1:j2]
    return "".join(out)


def cmd_format(a):
    names = a.file or (git("diff", "--name-only", "--diff-filter=d", a.base, "--", "src", "test", "tools", "examples").split() +
                       git("ls-files", "--others", "--exclude-standard", "--", "src", "test", "tools", "examples").split())
    changed = 0
    for name in sorted({one for one in names if one.endswith((".c", ".h")) and not one.endswith(RUNNER)}):
        path = os.path.join(ROOT, name)
        begin = text_of(path)
        if subprocess.run(["clang-format", "-i", path], check=False).returncode != 0:
            return 1
        old = git("show", "%s:%s" % (a.base, name))
        text = without_layout(old, text_of(path)) if old else text_of(path)
        if a.check:
            text, wanted = begin, text
        else:
            wanted = text
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        if wanted != begin:
            changed += 1
            print(("not in the format: " if a.check else "formatted: ") + name)
    return 1 if a.check and changed else 0


def register_back(tree):
    name = os.path.join("tools", "dev_env", "tracematrix.txt")
    shutil.copyfile(os.path.join(tree, name), os.path.join(ROOT, name))


def cmd_trace(a):
    """One copy has the four builds, because the measurements read the files of the tree that they are in."""
    tree = copied(a, "trace")
    cache = os.path.join(os.path.abspath(a.root), "acvp")
    # The measurements run the vectors themselves, and they read this variable for the folder.
    env = dict(os.environ, PYTHONUTF8="1", IDEMIP_ACVP_CACHE=cache)
    common = fetched(tree, ["IDEMIP_CRYPTO_ALL=ON", "IDEMIP_ACVP=ON", "IDEMIP_ACVP_CACHE=" + cache] + libraries(a))
    matrix = [sys.executable, "tools/dev_env/tracematrix.py"]
    jobs = max(1, (os.cpu_count() or 2) // 2)

    def pair(names, defines, suites):
        """The two builds do not need each other, so they share the processors."""
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            ends = [pool.submit(build_one, name, common + defines + more, tree, jobs, suites, "build/" + name)
                    for name, more in zip(names, ([], OLDER))]
            return all([report(one.result()) for one in ends])

    def run(command):
        print("$ " + " ".join(command[1:]))
        sys.stdout.flush()
        return subprocess.run(command, cwd=tree, env=env, check=False).returncode

    if a.what in ("all", "cover"):
        if not pair(("cov", "cov2"), ["IDEMIP_COVERAGE=ON"], []):
            return 1
        cover = ["--cover", "build/cov", "--cover", "build/cov2"]
        if run(matrix + cover + ["--write", "--csv", "build/tracematrix.csv"]):
            return 1
        register_back(tree)
    if a.what in ("all", "faults"):
        # tracemutate.py runs each case with no fault first, so the suites have no run of their own here.
        if not pair(("mutate", "mutate2"), FAULTS, None):
            return 1
        measure = [sys.executable, "tools/dev_env/tracemutate.py", "build/mutate", "build/mutate2"]
        if a.only:
            return run(measure + [word for one in a.only for word in ("--only", one)])
        if run(measure + ["--write"]):
            return 1
        register_back(tree)
    run(matrix + ["--write"] + [word for one in a.review or [] for word in ("--review", one)])
    register_back(tree)
    status = run(matrix + ["--check"])
    text = text_of(os.path.join(tree, "tools", "dev_env", "tracematrix.txt"))
    for part in ("unreached", "absent", "insensitive"):
        rows = [one for one in text.split("\n[%s]\n" % part)[1].split("\n[")[0].splitlines() if one and not one.startswith("#")]
        print("[%s] has %d" % (part, len(rows)))
        for one in rows:
            print("    " + one)
        status = status or (1 if rows else 0)
    return status


def fetched(tree, more):
    """The definitions @p more for builds that share one tree. CMake fetches embedded_types into the tree, and two builds that do so at
    the same time break each other. So one configure goes first, and the builds take what it fetched."""
    if any(one.startswith("FETCHCONTENT_SOURCE_DIR_EMBEDDED_TYPES=") for one in more):
        return more
    log = os.path.join(tree, "build", "fetch.log")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    if logged(["cmake", "-S", ".", "-B", "build/fetch", "-G", "Ninja"] + ["-D" + one for one in more], tree, log) != 0:
        raise Refused("CMake does not fetch embedded_types: " + log)
    return more + ["FETCHCONTENT_SOURCE_DIR_EMBEDDED_TYPES=" + os.path.join(tree, "deps", "embedded_types").replace(os.sep, "/")]


def cmd_verify(a):
    """The builds of each compiler, and then test/verify/verify.py over them."""
    tree = copied(a, "verify")
    rows = list(VERIFIED)
    for one in a.compiler or []:
        name = re.sub(r"^x86_64-linux-gnu-", "", os.path.basename(one))
        rows += [(name, one, "-g", False, []), (name + "-lto", one, "-g", True, [])]
    for name, compiler, _, flags in TARGETS:
        if name in (a.target or []):
            # A target can have no instruction for an atomic of 64 bits, so the link leaves out each function that nobody calls.
            options = [one for one in build_sets()["target-" + name] if not one.startswith(("CMAKE_C_", "CMAKE_EXE_", "IDEMIP_"))]
            rows.append((name, compiler + "-gcc", ("-g -O2 -ffunction-sections -fdata-sections " + flags).strip(), False,
                         options + ["CMAKE_EXE_LINKER_FLAGS=-static -Wl,--gc-sections"]))
    more = fetched(tree, ["IDEMIP_CRYPTO_ALL=ON"] + libraries(a))
    jobs = max(1, (os.cpu_count() or 2) // a.parallel)

    def work(row):
        name, compiler, flags, lto, options = row
        kind = ["CMAKE_BUILD_TYPE=Release", "IDEMIP_LTO=ON"] if lto else ["CMAKE_BUILD_TYPE=None", "IDEMIP_LTO=OFF"]
        defines = kind + ["CMAKE_C_COMPILER=" + compiler, "CMAKE_C_FLAGS=" + flags] + more + options
        return build_one(name, defines, tree, jobs, ["fuzz_replay", "message_replay"], "build/verify/" + name, False)

    if not at_once(a, [lambda row=one: work(row) for one in rows]):
        return 1
    if a.no_compare:
        return 0
    for name in ("gcc", "gcc-older"):
        shutil.rmtree(os.path.join(tree, "build", "verify", name, "fuzz_mutated"), ignore_errors=True)
        subprocess.run([sys.executable, "test/fuzz/mutate.py", "build/verify/%s/fuzz_mutated" % name, str(a.runs), str(a.seed)], cwd=tree,
                       stdout=subprocess.DEVNULL, check=True)
    more = [word for one in a.module or [] for word in ("--module", one)] + [word for one in a.tag or [] for word in ("--tag", one)]
    more += ["--no-ghidra"] if a.no_ghidra else []
    return subprocess.run([sys.executable, "test/verify/verify.py", "build/verified"] + ["build/verify/" + row[0] for row in rows] + more,
                          cwd=tree, check=False).returncode


def at_once_quiet(works):
    """The answers of some steps that do not need each other, which run at the same time."""
    with concurrent.futures.ThreadPoolExecutor(len(works)) as pool:
        return [one.result() for one in [pool.submit(work) for work in works]]


def cmd_wcet(a):
    """The bound of each entry: the turns of each loop against its ceiling, and the time of each call by the monotonic clock."""
    libs = libraries(a)
    common = ["CMAKE_BUILD_TYPE=Release", "IDEMIP_LTO=OFF", "IDEMIP_CRYPTO_ALL=ON"]

    def run(tree, *words):
        return subprocess.run([sys.executable] + list(words), cwd=tree, check=False).returncode

    if a.what in ("all", "turns"):
        # RFC 6675 and its like do not run where a later method takes their place, so the loops need two builds. The second one
        # has the arm of a UDP datagram with no options too.
        trees = [copied(a, name) for name in ("turns", "turns2")]
        jobs = max(1, (os.cpu_count() or 2) // 2)
        plants = [["plant"], ["plant", "--fewer"]]
        if not all(at_once_quiet([lambda tree=tree, words=words: run(tree, "tools/dev_env/wcet_count.py", *words) == 0
                                  for tree, words in zip(trees, plants)])):
            return 1

        def count(tree, more):
            flags = ["IDEMIP_WCET_COUNT=ON", "CMAKE_C_COMPILER=gcc", "CMAKE_C_FLAGS=-fcallgraph-info=su -fno-ipa-icf"]
            # MMgr has counters too, so each copy takes its own one.
            own = [one for one in libs if not one.startswith("IDEMIP_MMGR_DIR=")] + ["IDEMIP_MMGR_DIR=" + os.path.join(tree, "deps", "mmgr")]
            done = build_one(os.path.basename(tree), common + flags + own + more, tree, jobs, [], tested=False)
            if done.passed and run(tree, "test/wcet/run.py", "turns", "build/all", "--jobs", str(jobs)):
                return done._replace(passed=False, step="run")
            return done

        if not at_once(a, [lambda one=one: count(*one) for one in zip(trees, ([], OLDER + ["IDEMIP_ENABLE_UDP_OPTIONS=OFF"]))]):
            return 1
        # The calls of the compiler show that the tool sees each call of the source. The counters are in this source too.
        if any([run(tree, "tools/dev_env/wcet.py", "--graph", "build/all/CMakeFiles/idemip.dir") for tree in trees]):
            return 1
        turns = [os.path.join(tree, "build", "all", "turns") for tree in trees]
        bad = run(trees[0], "tools/dev_env/wcet_count.py", "sizes" if a.write else "read", *turns)
        if a.write:
            shutil.copyfile(os.path.join(trees[0], "tools", "dev_env", "wcet_sizes.tsv"), os.path.join(ROOT, "tools", "dev_env", "wcet_sizes.tsv"))
        if bad:
            return 1
    if a.what in ("all", "times"):
        # The programs run after the build, and on a part of the processors, so that the runs are quiet.
        tree = copied(a, "wcet")
        if not report(build_one("wcet", common + ["IDEMIP_WCET=ON"] + libs, tree, os.cpu_count() or 2, [], tested=False)):
            return 1
        if run(tree, "test/wcet/run.py", "times", "build/all", "--runs", str(a.runs)):
            return 1
        if not a.write:
            return run(tree, "tools/dev_env/wcet.py", "--against", "build/all/wcet")
        if run(tree, "tools/dev_env/wcet.py", "--write", "--times", "build/all/wcet"):
            return 1
        for name in ("wcet.tsv", "wcet.md"):
            shutil.copyfile(os.path.join(tree, "docs", name), os.path.join(ROOT, "docs", name))
    return 0


def cmd_coupling(a):
    """The values that go from one unit to another, each with a fault that a suite must show."""
    libs = libraries(a)
    trees = [copied(a, name) for name in ("coupling", "coupling2")]
    tool = [sys.executable, "tools/dev_env/coupling.py"]
    if any(subprocess.run(tool + ["plant"], cwd=tree, check=False).returncode for tree in trees):
        return 1
    jobs = max(1, (os.cpu_count() or 2) // 2)
    common = ["CMAKE_BUILD_TYPE=Release", "IDEMIP_LTO=OFF", "IDEMIP_CRYPTO_ALL=ON", "IDEMIP_COUPLING=ON", "IDEMIP_CASE_SELECT=ON"] + libs

    def work(tree, more):
        return build_one(os.path.basename(tree), common + more, tree, jobs, [], tested=False)

    if not at_once(a, [lambda one=one: work(*one) for one in zip(trees, ([], OLDER))]):
        return 1
    builds = [os.path.join(tree, "build", "all") for tree in trees]
    status = subprocess.run(tool + ["measure"] + builds + (["--write"] if a.write else ["--part", a.part]), cwd=trees[0], check=False).returncode
    made = os.path.join(trees[0], "tools", "dev_env", "coupling.txt")
    if a.write and os.path.isfile(made):
        shutil.copyfile(made, os.path.join(ROOT, "tools", "dev_env", "coupling.txt"))
    return status


def cmd_regress(a):
    """Each defect of tools/dev_env/regress.txt in its file again, and the case of it, which must fail."""
    tree = copied(a, "regress")
    jobs = max(1, (os.cpu_count() or 2) // 2)
    common = fetched(tree, FAULTS + ["IDEMIP_CRYPTO_ALL=ON"] + libraries(a))

    def work(name, more, suites):
        return build_one(name, common + more, tree, jobs, suites, "build/" + name, False)

    # A defect can be in code that a later method takes the place of, and one can be a read that changes no result. The
    # widest word goes the farthest past an end.
    names = ("mutate", "mutate2", "sanitized")
    if not at_once(a, [lambda one=one: work(*one) for one in zip(names, ([], OLDER, [SANITIZED, "IDEMIP_WORD_BITS=64"]), (None, None, SANITIZED_SUITES))]):
        return 1
    command = [sys.executable, "tools/dev_env/regress.py", "measure"] + ["build/" + name for name in names]
    return subprocess.run(command + (["--only", a.only] if a.only else []), cwd=tree, check=False).returncode


def cmd_footprint(a):
    tree = copied(a, "footprint")
    for count in (5, 2):
        out, log = "build/count%d" % count, os.path.join(tree, "build", "count%d.log" % count)
        os.makedirs(os.path.dirname(log), exist_ok=True)
        defines = ["BUILD_TESTING=OFF", "IDEMIP_WORD_BITS=32", "CMAKE_C_FLAGS=-DIDEMIP_TCP_PCBS=%d" % count] + libraries(a)
        if (logged(["cmake", "-S", ".", "-B", out, "-G", "Ninja"] + ["-D" + one for one in defines], tree, log) != 0 or
                logged(["cmake", "--build", out, "--target", "idemip_sizes"], tree, log) != 0):
            print("\n".join(reasons(text_of(log))))
            return 1
        print("== %d connections" % count)
        sys.stdout.flush()
        subprocess.run([os.path.join(tree, out, "idemip_sizes")], check=False)
    return 0


def cxx_library():
    """The definition that lets clang link libFuzzer, where clang takes a GCC with no C++ library and g++ has one."""
    def place(compiler):
        done = subprocess.run([compiler, "-print-file-name=libstdc++.so"], stdout=subprocess.PIPE, text=True, check=False)
        return os.path.dirname(done.stdout.strip())

    if place("clang") or not shutil.which("g++"):
        return []
    return ["CMAKE_EXE_LINKER_FLAGS=-L" + one for one in [place("g++")] if one]


def cmd_fuzz(a):
    """Replay the seeds and the mutated inputs, and then search. The first input that breaks a rule ends the run."""
    tree = copied(a, "fuzz")
    defines = ["CMAKE_C_COMPILER=clang", "CMAKE_BUILD_TYPE=RelWithDebInfo", "IDEMIP_FUZZ=ON", "BUILD_TESTING=OFF", "IDEMIP_CRYPTO_ALL=ON"]
    defines += cxx_library() + libraries(a)
    if not report(build_one("fuzz", defines, tree, os.cpu_count() or 2, None, "build/fuzz")):
        return 1
    log = os.path.join(tree, "build", "fuzz_run.log")
    for name in ("fuzz_corpus", "fuzz_mutated", "message_corpus", "fuzz_found"):
        shutil.rmtree(os.path.join(tree, "build", name), ignore_errors=True)
    os.makedirs(os.path.join(tree, "build", "fuzz_found"))
    with open(log, "w", encoding="utf-8"):
        pass

    def program(name, longest):
        return [os.path.join(tree, "build", "fuzz", name), "-timeout=10", "-rss_limit_mb=2048", "-max_len=%d" % longest,
                "-artifact_prefix=build/fuzz_found/"]

    frames, messages = program("fuzz_dispatch", 4096), program("fuzz_message", 60000)
    search = ["-max_total_time=%d" % a.seconds, "-fork=4"]
    for name in ("frames", "messages"):
        os.makedirs(os.path.join(tree, "build", "fuzz_found", name))
    steps = (("the seeds", [sys.executable, "test/fuzz/seed_corpus.py", "build/fuzz_corpus"]),
             ("the mutated inputs", [sys.executable, "test/fuzz/mutate.py", "build/fuzz_mutated"]),
             ("the messages", [sys.executable, "test/fuzz/message_corpus.py", "build/message_corpus"]),
             ("the replay of the frames", frames + ["-runs=0", "build/fuzz_corpus", "build/fuzz_mutated"]),
             ("the replay of the messages", messages + ["-runs=0", "build/message_corpus"]),
             ("the search of %d s over the frames" % a.seconds, frames + search + ["build/fuzz_found/frames", "build/fuzz_corpus"]),
             ("the search of %d s over the messages" % a.seconds,
              messages + search + ["build/fuzz_found/messages", "build/message_corpus"]))
    for title, command in steps:
        if logged(command, tree, log) != 0:
            print("%s FAILED" % title)
            lines = [one for one in text_of(log).splitlines() if re.search("ERROR|SUMMARY|FUZZ_CHECK|runtime error", one)]
            print("\n".join("    " + one for one in lines[:10] + ["log: " + log, "inputs: " + os.path.join(tree, "build", "fuzz_found")]))
            return 1
        print("%s passed" % title)
        sys.stdout.flush()
    return 0


def cmd_sonar(a):
    return subprocess.run([sys.executable, "tools/dev_env/sonar.py", a.what], cwd=ROOT, check=False).returncode


def cmd_docs(a):
    tree = copied(a, "all")
    base = [sys.executable, "tools/dev_env/docsgen.py", "--build-dir", "build/all"]
    if subprocess.run(base + ["--check" if a.check else "--write"], cwd=tree, check=False).returncode != 0:
        return 1
    if not a.check:
        page = os.path.join("docs", "index.html")
        shutil.copyfile(os.path.join(tree, page), os.path.join(ROOT, page))
    return 0


def cmd_ci(a):
    """Wait for each run of a commit. A run can start late, so the end is two equal lists that are whole."""
    sha = git("rev-parse", a.commit).strip()
    before = None
    while True:
        done = subprocess.run(["gh", "run", "list", "--commit", sha, "--json", "name,status,conclusion,databaseId"], cwd=ROOT,
                              stdout=subprocess.PIPE, check=False)
        if done.returncode != 0:
            return 1
        runs = sorted((one["name"], one["status"], one["conclusion"], one["databaseId"]) for one in json.loads(done.stdout))
        if runs and runs == before and all(one[1] == "completed" for one in runs):
            break
        before = runs
        time.sleep(60)
    for name, _, end, number in runs:
        print("%-40s %s  %s" % (name, end, number))
    return 0 if all(one[2] in ("success", "skipped") for one in runs) else 1


def cmd_round(a):
    """Everything that a push needs, with the shorter parts first."""
    a.name, a.suite, a.define, a.list, a.lines, a.what, a.review, a.only = [], [], [], False, 25, "all", [], []
    a.seconds = 60
    a.set = [one for one in build_sets() if not one.startswith(("constant-time", "word-", "target-"))]
    passed = True
    steps = (("build", cmd_build), ("each", cmd_each), ("coverage", cmd_coverage), ("fuzz", cmd_fuzz), ("trace", cmd_trace),
             ("check", cmd_check))
    for title, step in steps:
        print("== " + title)
        sys.stdout.flush()
        passed = step(a) == 0 and passed
    print("the round passed" if passed else "the round FAILED")
    return 0 if passed else 1


def add_commands(sub):
    """Give test/harness.py the commands of this file."""
    def command(name, function, text):
        p = sub.add_parser(name, help=text)
        p.add_argument("--root", default=os.environ.get("IDEMIP_HARNESS_ROOT") or os.path.join(ROOT, "build", "harness"),
                       help="where the copies and the builds go; IDEMIP_HARNESS_ROOT sets the default")
        p.add_argument("--libraries", metavar="TREE", help="a tree of idemIP whose deps/mmgr and deps/embedded_types to use")
        p.add_argument("--parallel", type=int, default=4, help="how many sets or checks run at the same time")
        p.set_defaults(fn=lambda a: refused(function, a))
        return p

    def build_words(p):
        p.add_argument("--suite", nargs="+", help="build and run these suites alone")
        p.add_argument("-D", "--define", action="append", metavar="VAR=VALUE", help="one more CMake definition")

    p = command("build", cmd_build, "build one or more sets with -Werror and run their suites")
    p.add_argument("set", nargs="*", help="the sets, or all; --list has their names")
    p.add_argument("--list", action="store_true", help="each set and its options")
    build_words(p)
    command("each", cmd_each, "compile the library with each feature off alone")
    build_words(command("coverage", cmd_coverage, "run the suites and name each line and branch that no case takes"))
    command("included", cmd_included, "the suites of MMgr at the commit of this tree, and the coverage of its source; needs gcovr")
    p = command("check", cmd_check, "the checks of the tree that need no build")
    p.add_argument("name", nargs="*", help="these checks alone")
    p.add_argument("--lines", type=int, default=25, help="how much of the output of a check that fails")
    p = command("format", cmd_format, "clang-format over the changed C files")
    p.add_argument("file", nargs="*", help="these files, and not the changed ones")
    p.add_argument("--base", default="HEAD", help="the commit that the changes count from")
    p.add_argument("--check", action="store_true", help="change nothing, and fail where the format is not there")
    p = command("trace", cmd_trace, "measure the traceability matrix and write its register")
    p.add_argument("what", nargs="?", choices=("all", "cover", "faults", "register"), default="all")
    p.add_argument("--only", nargs="+", metavar="CLAUSE", help="with faults: measure these clauses, and write nothing")
    p.add_argument("--review", action="append", metavar="ITEM", help="accept a function that changed alone, after a read")
    p = command("verify", cmd_verify, "compare the behavior, the IR and the machine code of each compiler; needs Linux, gcc, clang and llvm-objdump")
    p.add_argument("--compiler", action="append", metavar="CC", help="one more compiler, with LTO and with none")
    p.add_argument("--target", action="append", choices=[one[0] for one in TARGETS], help="a target too, in its emulator")
    p.add_argument("--no-compare", action="store_true", help="make the builds alone, for test/build_proof.py")
    p.add_argument("--module", action="append", metavar="UNIT", help="the machine code of this unit of src/ alone, as tcp_out, any number of times")
    p.add_argument("--tag", action="append", metavar="FOLDER", help="the units of this folder of src/ alone, as nd, any number of times")
    p.add_argument("--runs", type=int, default=20000, help="the mutated inputs that each build replays")
    p.add_argument("--seed", type=int, default=0, help="another seed gives other mutated inputs")
    p.add_argument("--no-ghidra", action="store_true", help="with a unit or a tag: leave Ghidra out")
    p = command("coupling", cmd_coupling, "a fault on each value that goes from one unit to another")
    p.add_argument("--write", action="store_true", help="put the values that no suite shows into the register")
    p.add_argument("--part", default="1/1", metavar="K/N", help="the values of one part of N, for N runs at the same time")
    p = command("regress", cmd_regress, "each defect of tools/dev_env/regress.txt, and the case that fails for it")
    p.add_argument("--only", metavar="NAME", help="the defect with this name alone")
    p = command("wcet", cmd_wcet, "the turns of each loop against its ceiling, and the time of each entry; needs Linux on x86-64")
    p.add_argument("what", nargs="?", choices=("all", "turns", "times"), default="all")
    p.add_argument("--runs", type=int, default=7, help="how many times each program runs")
    p.add_argument("--write", action="store_true", help="put the times into docs/wcet.tsv and docs/wcet.md, and the sizes into tools/dev_env/wcet_sizes.tsv")
    command("footprint", cmd_footprint, "the memory of each unit, with 5 connections and with 2")
    p = command("docs", cmd_docs, "write the generated parts of docs/index.html from the build of `build all`")
    p.add_argument("--check", action="store_true", help="fail where the page is out of date")
    p = command("fuzz", cmd_fuzz, "replay the seeds and the mutated inputs, then search; needs clang")
    p.add_argument("seconds", nargs="?", type=int, default=60, help="how long the search runs")
    p = command("sonar", cmd_sonar, "what SonarCloud says of the main branch")
    p.add_argument("what", nargs="?", choices=("state", "gaps", "copies"), default="state")
    p = command("ci", cmd_ci, "wait for the workflows of a commit")
    p.add_argument("commit", nargs="?", default="HEAD")
    command("round", cmd_round, "each build, each check and each measurement, for a push")


def root_of(name):
    """The folder of the copies and the builds. In the tree it is under build/ alone, which git ignores. Git Bash gives a
    Linux path to wsl as C:/Program Files/Git/..., and in Linux that is a folder of the current one."""
    path = os.path.expanduser(name)
    inside = os.path.relpath(os.path.abspath(path), ROOT).replace(os.sep, "/") if same_drive(path) else ".."
    if inside.split("/")[0] not in ("..", "build"):
        raise Refused("--root %s is in the tree of the repository, and not under build/" % name)
    return path


def same_drive(path):
    return os.path.splitdrive(os.path.abspath(path))[0].lower() == os.path.splitdrive(ROOT)[0].lower()


def refused(function, a):
    # A program that pip installs for one user is not always in the path.
    os.environ["PATH"] += os.pathsep + os.path.expanduser("~/.local/bin")
    # The name of a run can have a character that the console does not.
    sys.stdout.reconfigure(errors="replace")
    try:
        a.root = root_of(a.root)
        return function(a)
    except Refused as why:
        print(why)
        return 2
