#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The machine code of each unit of src/, for each compiler, so that a person can read one unit beside itself.

test/verify/verify.py calls this file. A unit is a source file of src/, and its name is the name of that file with no end. A
tag is a folder of src/, and it has each unit below it. For each unit, OUT/units/UNIT has:

  BUILD.dis      each function that has a symbol, with its instructions. An address is no part of them. For an LTO build, the
                 functions come from the image of the whole library
  BUILD.gimple   for GCC with no LTO: the last form of the source ahead of the instructions
  BUILD.ghidra/  what Ghidra makes of the object: one C file for each function. Only a run that names its units has this,
                 because one object takes many seconds. Ghidra does not know s390x, and an LTO build has no object to read
  functions.tsv  the number of instructions of each function in each build, and the number that Ghidra counts beside it. A
                 function that a compiler put into its callers has no number

The script that Ghidra runs is the one of MMgr, deps/mmgr/test/verify/DecompileAll.java.
"""
import collections
import concurrent.futures
import glob
import os
import re
import shutil
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPTS = os.path.join(ROOT, "deps", "mmgr", "test", "verify")
# Each run of Ghidra is a Java machine with about 1 GiB.
GHIDRA_AT_ONCE = 3
GHIDRA_SECONDS = 900
EM_S390 = 22


def units_of(root=ROOT):
    """The name of each unit to its path."""
    out = {}
    for path in sorted(glob.glob(os.path.join(root, "src", "**", "*.c"), recursive=True)):
        name = os.path.splitext(os.path.basename(path))[0]
        if name in out:
            raise SystemExit("verify: two units have the name %s" % name)
        out[name] = os.path.relpath(path, root).replace(os.sep, "/")
    return out


def tags_of(units):
    """Each folder of src/ to its units. A folder in a folder is a tag too."""
    out = collections.defaultdict(set)
    for name, path in units.items():
        for tag in path.split("/")[1:-1]:
            out[tag].add(name)
    return dict(out)


def chosen(names, tags, units):
    """The units that a person named, in order. With no name and no tag, each unit."""
    known, out = tags_of(units), set(names or [])
    wrong = sorted(out - set(units))
    if wrong:
        raise SystemExit("verify: there is no unit %s" % ", ".join(wrong))
    for tag in tags or []:
        if tag not in known:
            raise SystemExit("verify: there is no tag %s. The tags are %s" % (tag, ", ".join(sorted(known))))
        out |= known[tag]
    return sorted(out or units)


def headless():
    """The program of Ghidra that runs with no window, or nothing."""
    found = [os.environ.get("GHIDRA_HEADLESS"), shutil.which("analyzeHeadless")]
    found += sorted(glob.glob(os.path.expanduser("~/ghidra/ghidra_*/support/analyzeHeadless")), reverse=True)
    return next((one for one in found if one and os.path.isfile(one)), None)


def machine_of(path):
    """The machine of an ELF object, e_machine, or 0 for another file."""
    with open(path, "rb") as handle:
        head = handle.read(20)
    return int.from_bytes(head[18:20], "big" if head[5:6] == b"\x02" else "little") if head[:4] == b"\x7fELF" else 0


def owners_of(plain, units):
    """Each function to the units whose object defines it, from the listings of a build with no LTO: {source: {function: lines}}."""
    by_path = {path: name for name, path in units.items()}
    out = collections.defaultdict(set)
    for source, functions in plain.items():
        for function in functions:
            out[function].add(by_path[source])
    return out


def of_image(functions, owners, name_of_symbol):
    """The functions of one image, for each unit. A static function of two units can have one name, and each unit then has it."""
    out = collections.defaultdict(dict)
    for symbol, lines in functions.items():
        for unit in owners.get(symbol) or owners.get(name_of_symbol(symbol)) or ():
            out[unit][symbol] = lines
    return out


def write_listing(folder, build, functions):
    with open(os.path.join(folder, build + ".dis"), "w", encoding="utf-8") as handle:
        for name, lines in sorted(functions.items()):
            handle.write("%s: %d instructions\n%s\n\n" % (name, len(lines), "\n".join("    " + one for one in lines)))


def is_gcc(words):
    return "clang" not in os.path.basename(words[0])


def gimple(words, where, path):
    """What is wrong with the last form that GCC has of one source, which goes to @p path."""
    at = words.index("-o")
    plain = [word for index, word in enumerate(words) if index not in (at, at + 1)]
    done = subprocess.run(plain + ["-fdump-tree-optimized=" + path, "-o", os.devnull], cwd=where, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, check=False)
    if done.returncode or not os.path.isfile(path):
        return "GCC gives no GIMPLE: %s" % done.stdout.decode("utf-8", "replace")[-200:]
    return ""


def counts_in(table):
    """Each function to the number of its instructions, from the functions.tsv that the script of Ghidra writes."""
    out = {}
    with open(table, encoding="utf-8") as handle:
        for line in handle.read().splitlines()[1:]:
            cells = line.split("\t")
            if len(cells) >= 4 and cells[3].isdigit():
                out[cells[0]] = int(cells[3])
    return out


def decompiled(program, path, folder):
    """(what is wrong, the count of each function) of one object that Ghidra reads into @p folder."""
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(os.path.join(folder, "project"))
    try:
        done = subprocess.run([program, os.path.join(folder, "project"), "verify", "-import", path, "-scriptPath", SCRIPTS, "-postScript",
                               "DecompileAll.java", folder, "-deleteProject"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=GHIDRA_SECONDS, check=False)
        said = done.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        said = "no end after %d s" % GHIDRA_SECONDS
    shutil.rmtree(os.path.join(folder, "project"), ignore_errors=True)
    table = os.path.join(folder, "functions.tsv")
    counts = counts_in(table) if os.path.isfile(table) else {}
    return ("" if counts else "Ghidra gives no function: %s" % said.strip()[-200:]), counts


def write_table(folder, builds, rows, ghidra):
    """The counts of one unit, and the functions whose counts are not the same in each build that has them."""
    columns = [column for build in builds for column in (build, build + ":ghidra") if column == build or build in ghidra]
    names = sorted({name for functions in rows.values() for name in functions})
    differ = []
    with open(os.path.join(folder, "functions.tsv"), "w", encoding="utf-8") as handle:
        handle.write("\t".join(["function"] + columns) + "\n")
        for name in names:
            own = {build: len(rows[build][name]) for build in builds if name in rows.get(build, {})}
            cells = dict(own, **{build + ":ghidra": ghidra[build].get(name, "") for build in ghidra})
            handle.write("\t".join([name] + [str(cells.get(column, "")) for column in columns]) + "\n")
            if len(set(own.values())) > 1:
                differ.append(name)
    return names, differ


def write(out, picked, units, listings, sources, with_ghidra, named=True):
    """Each file of each unit, and what is wrong.

    @p listings has each build to {unit: {function: instructions}}. @p sources has each build with no LTO to
    {path: (object, command, directory)}. A unit that a build compiles has code, and so does each unit that a person @p named.
    The configuration of a run can leave another unit out, and the last line then has its name.
    """
    left_out = []
    home = os.path.join(out, "units")
    shutil.rmtree(home, ignore_errors=True)
    problems, ghidra, waits = [], collections.defaultdict(lambda: collections.defaultdict(dict)), []
    program = headless() if with_ghidra else None
    if with_ghidra and not program:
        raise SystemExit("verify: there is no Ghidra. Give its analyzeHeadless in GHIDRA_HEADLESS, or leave it out with --no-ghidra")
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 2) as pool, \
            concurrent.futures.ThreadPoolExecutor(GHIDRA_AT_ONCE) as slow:
        for unit in picked:
            folder = os.path.join(home, unit)
            os.makedirs(folder)
            if not any(listings[build].get(unit) for build in listings):
                there = named or any(units[unit] in rows for rows in sources.values())
                (problems if there else left_out).append("%s: no build has machine code of it" % unit)
            for build in listings:
                write_listing(folder, build, listings[build].get(unit, {}))
                place, words, where = sources.get(build, {}).get(units[unit], (None, None, None))
                if place is None:
                    continue
                if is_gcc(words):
                    waits.append((unit, build, None, pool.submit(gimple, words, where, os.path.join(folder, build + ".gimple"))))
                if program and machine_of(place) != EM_S390:
                    waits.append((unit, build, True, slow.submit(decompiled, program, place, os.path.join(folder, build + ".ghidra"))))
        for unit, build, reads, end in waits:
            wrong = end.result()
            if reads:
                wrong, ghidra[unit][build] = wrong
            if wrong:
                problems.append("%s in %s: %s" % (unit, build, wrong))
    functions, differ = 0, 0
    for unit in picked:
        names, others = write_table(os.path.join(home, unit), list(listings), {build: listings[build].get(unit, {}) for build in listings}, ghidra[unit])
        functions, differ = functions + len(names), differ + len(others)
    print("units     %d units in %d builds, %d functions, %d with another count of instructions in another build%s" % (
        len(picked), len(listings), functions, differ, ", and Ghidra read %d objects" % sum(map(len, ghidra.values())) if program else ""))
    if left_out:
        print("          no build of this run compiles %s" % ", ".join(one.partition(":")[0] for one in left_out))
    return problems


def without_copy(symbol):
    """The function with no mark of a copy that the compiler made."""
    return re.sub(r"\.(?:constprop|isra|part|cold|llvm)(?:\.\d+)?", "", symbol)
