#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""harness.py verify: the library as each compiler builds it, compared, with the machine code of each clause of an RFC.

A clause is a rule for what a host does. The case that shows it runs the build of one compiler. This tool reads the build of
each compiler, and it has five parts:

  behavior  The two fuzz harnesses replay the same inputs in each build. Each one writes each frame that the library sends,
            and each status, verdict and answer. The text of each build must be the text of the first one.
  ir        Clang alone: each source goes to LLVM IR, and from the IR to an object. Each function of that object must have
            the instructions of the direct compile. So the IR that a person reads is the program that runs. An LTO link saves
            its modules with no order for the uses of a value, and the code generator breaks a tie by that order. So the
            instructions can differ there. The harnesses are then built from the saved modules, and behavior compares them too.
  code      Each instruction goes to the innermost function of the source that it comes from, by the line table. So the code
            of a function that a compiler put in its caller counts too. A compiler can fold a short function into one
            instruction of its caller, with the line of the caller. The IR ahead of each optimization then says that this
            configuration has the function, and who calls it, and that caller must have code. An instruction must have a source.
  audit     For each function that carries a clause: the text of its clauses, its IR, and its instructions in each build.
  units     For each unit of src/: its functions with their instructions in each build, the last GIMPLE of GCC, and what Ghidra
            makes of its object. test/verify/units.py has it.

With LTO, the linker makes the machine code, and it drops or renames each function that nobody outside the program names. So
this tool links the library into an image of its own, with a table of symbols that it writes: each symbol that the objects of
the build with no LTO define. The image must then define each of them, and the parts above read that image.

    python test/verify/verify.py OUT BUILD BUILD... [--module UNIT] [--tag FOLDER]

With a unit or a tag, ir, code, audit and units read those units alone. behavior reads the whole library, because a harness
runs the stack as one program.

A build can be for another target. CMake then has the emulator that runs its harnesses, and behavior and code read it too.

BUILD is a build with the two harnesses and -g. The first one has no LTO. The name of a build names its compiler. A build whose
name ends with -older has the options that let RFC 6675 and RFC 5681 run, and it goes with the other builds of that name. A
clause must have code in each build of one of the two groups.
In OUT, functions.tsv has the number of
instructions of each function in each build, clauses.tsv has each clause with its functions, and audit/ has one file for each
function.
"""
import argparse
import collections
import concurrent.futures
import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools", "dev_env"))

sys.path.insert(0, HERE)

import rfc  # noqa: E402  the folder of the tools goes on the path first
import tracecode  # noqa: E402
import tracematrix  # noqa: E402
import units  # noqa: E402

REPLAYS = (("fuzz_replay", ("fuzz_corpus", "fuzz_mutated")), ("message_replay", ("message_corpus",)))
# An input is a file name of about 100 octets, and one command line has 2 MiB of room.
AT_ONCE = 2000
OLDER = "-older"
PARTS = ["behavior", "ir", "code", "units"]
# The two flags let the IR hold the order that the code generator breaks a tie by, and let the second step run the code
# generator alone. The step goes by way of bitcode, and a person reads the text of the same module.
TO_IR = ["-c", "-emit-llvm", "-Xclang", "-emit-llvm-uselists"]
TO_TEXT = ["-S", "-emit-llvm"]
FROM_IR = ["-Xclang", "-disable-llvm-passes"]


def objdump_name():
    names = ["llvm-objdump"] + ["llvm-objdump-%d" % one for one in range(30, 14, -1)]
    found = [name for name in names if shutil.which(name)]
    if not found:
        raise SystemExit("verify: there is no llvm-objdump")
    return found[0]


# ---------------------------------------------------------------------------
# behavior
# ---------------------------------------------------------------------------


def inputs_of(build, folders, seeds):
    out = []
    for folder in [one for one in folders if not seeds or one != "fuzz_mutated"]:
        place = os.path.join(build, folder)
        if os.path.isdir(place):
            out += [os.path.join(place, name) for name in sorted(os.listdir(place)) if name.endswith(".bin")]
    return out


def emulator_of(cache):
    """The command that runs a program of a build, from the text of its CMakeCache.txt. A build for this machine has none."""
    found = re.search(r"^CMAKE_CROSSCOMPILING_EMULATOR:\w+=(.+)$", cache, re.M)
    return found.group(1).strip().split(";") if found else []


def traced(build, program, inputs):
    """The text of one harness over @p inputs."""
    if not os.path.isfile(os.path.join(build, "test", program)):
        return ["exit: the build has no %s" % program]
    lines, runs = [], []
    if os.path.isfile(os.path.join(build, "CMakeCache.txt")):
        runs = emulator_of(rfc.read(os.path.join(build, "CMakeCache.txt")))
    for at in range(0, len(inputs), AT_ONCE):
        done = subprocess.run(runs + [os.path.join(build, "test", program), "-t"] + inputs[at:at + AT_ONCE], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, check=False)
        lines += done.stdout.decode("ascii", "replace").splitlines()
        if done.returncode:
            lines.append("exit %d" % done.returncode)
    return lines


def first_difference(one, other):
    """(the input, the step, the line of each) where two texts differ, or nothing."""
    where, step = "", ""
    for left, right in zip(one + [""], other + [""] * (len(one) - len(other) + 1)):
        if left != right:
            return where, step, left[:120], right[:120]
        if left.startswith("input "):
            where, step = os.path.basename(left[6:]), ""
        elif left.startswith("step "):
            step = left
    return None if len(other) <= len(one) else (where, step, "", other[len(one)][:120])


def behavior(builds, seeds):
    problems, first = [], builds[0]
    for program, folders in REPLAYS:
        inputs = inputs_of(first, folders, seeds)
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 2) as pool:
            texts = dict(zip(builds, pool.map(lambda build: traced(build, program, inputs), builds)))
        base = texts[first]
        if not inputs or len(base) <= len(inputs):
            problems.append("%s: there is no input, or it says nothing" % program)
        if base and base[-1].startswith("exit"):
            problems.append("%s %s: %s" % (name_of(first), program, base[-1]))
        for build in builds[1:]:
            found = first_difference(base, texts[build])
            if found:
                problems.append("%s and %s differ in %s, input %s %s\n    %s\n    %s" % (
                    (name_of(first), name_of(build), program) + found))
        print("behavior  %-15s %5d inputs, %6d lines, %d builds" % (program, len(inputs), len(base), len(builds)))
    return problems


# ---------------------------------------------------------------------------
# ir
# ---------------------------------------------------------------------------


def name_of(build):
    return os.path.basename(os.path.normpath(build))


def commands(build):
    """(source, object, command) of each file of src/."""
    with open(os.path.join(build, "compile_commands.json"), encoding="utf-8") as handle:
        rows = json.load(handle)
    out = []
    for row in rows:
        source = os.path.relpath(os.path.join(row["directory"], row["file"]), ROOT).replace(os.sep, "/")
        words = shlex.split(row["command"])
        if source.startswith("src/") and "-o" in words and "idemip.dir" in words[words.index("-o") + 1]:
            out.append((source, os.path.join(row["directory"], words[words.index("-o") + 1]), words, row["directory"]))
    return out


def is_lto(build):
    return any(word.startswith("-flto") for word in commands(build)[0][2])


def names_in(path, option):
    done = subprocess.run(["nm", option, "--extern-only", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    return {line.split()[-1] for line in done.stdout.decode().splitlines() if len(line.split()) >= 2}


def symbol_table(build):
    """Each symbol that the objects of src/ define, from a build with no LTO."""
    out = set()
    for _, path, _, _ in commands(build):
        out |= names_in(path, "--defined-only")
    return sorted(out)


def libraries_of(build):
    """The archives that the link of a harness takes, in its order."""
    done = subprocess.run(["ninja", "-C", build, "-t", "commands", REPLAYS[0][0]], stdout=subprocess.PIPE, check=True)
    last = done.stdout.decode().strip().splitlines()[-1]
    out = []
    for word in shlex.split(last):
        if word.endswith(".a") and word not in out:
            out.append(word)
    return [os.path.join(build, one) for one in out]


def image_of(build, table, out):
    """(the image that an LTO link makes of the library with this symbol table, what is wrong with it)."""
    folder = os.path.join(out, "lto", name_of(build))
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    listed, image = os.path.join(folder, "table.txt"), os.path.join(folder, "image")
    with open(listed, "w", encoding="utf-8") as handle:
        handle.write("{\n%s};\n" % "".join("    %s;\n" % name for name in table))
    words = commands(build)[0][2]
    level = [word for word in words if re.match(r"-(?:O\w*|g|m32|m64)$", word)]
    way = ["-Wl,-plugin-opt=save-temps"] if "clang" in os.path.basename(words[0]) else ["-flto-partition=one", "-save-temps"]
    whole, rest = libraries_of(build)[:1], libraries_of(build)[1:]
    for old in modules_of(build):
        os.remove(old)
    done = subprocess.run([words[0], "-pie", "-nostdlib", "-Wl,-e,0", next(word for word in words if word.startswith("-flto")), "-Wl,--export-dynamic-symbol-list=" + listed,
                           "-Wl,--unresolved-symbols=ignore-all"] + level + way + ["-Wl,--whole-archive"] + whole +
                          ["-Wl,--no-whole-archive"] + rest + ["-o", image], cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    if done.returncode:
        return None, ["%s: the image does not link: %s" % (name_of(build), done.stdout.decode()[-300:])]
    left = sorted(set(table) - names_in(image, "--defined-only"))
    print("lto       %-15s %5d symbols in the table, %d that the image does not define" % (name_of(build), len(table), len(left)))
    return image, ["%s: the image does not define %s" % (name_of(build), name) for name in left]


def objects_of(build, images, paths=None):
    """(source, object) of each file of src/, or of the ones in @p paths, or the one image of an LTO build."""
    if build in images:
        return [("image", images[build])]
    return [(source, path) for source, path, _, _ in commands(build) if paths is None or source in paths]


def without_places(line):
    """An instruction with no address, because the place of a function in its section is no part of it. A constant stays."""
    line = re.sub(r"\s+(?:# |@ ).*$|\s+#$", "", line.strip()) if "%" not in line else re.sub(r"\s+#.*$", "", line.strip())
    line = re.sub(r"(?:0x)?[0-9a-f]+\s*<[^>]*>|<[^>]*>", "#", line)
    return re.sub(r"\s+", " ", re.sub(r"-?(?:0x[0-9a-f]+)?\(%rip\)", "#(%rip)", line))


def is_filler(instruction):
    """Alignment, which does nothing. It depends on the place of a function in its section."""
    return bool(re.match(r"(?:data16\w* |cs )*(?:nop[\w.]*|int3|xchgw %ax, %ax|bcr? 0, ?(?:%r)?0|jgnop .*)(?: |$)", instruction))


def listing(objdump, path):
    done = subprocess.run([objdump, "-d", "--no-show-raw-insn", "--no-leading-addr", path], stdout=subprocess.PIPE, check=True)
    out, name = {}, None
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        head = re.match(r"^\s*(?:[0-9a-f]+\s+)?<([^>]+)>:\s*$", line)
        if head:
            name = head.group(1)
            out[name] = []
        elif name and line[:1] in " \t" and line.strip() and not is_filler(without_places(line)):
            out[name].append(without_places(line))
    return out


def modules_of(build):
    """The modules that the last LTO link saved, each as it goes to the code generator."""
    return sorted(os.path.join(folder, name) for folder, _, names in os.walk(build) for name in names if name.endswith("precodegen.bc"))


def together(objdump, paths):
    """Each function of some objects. A static function of two sources can have one name, so each name has a list."""
    out = collections.defaultdict(list)
    with concurrent.futures.ProcessPoolExecutor(os.cpu_count() or 2) as pool:
        for found in pool.map(functools.partial(listing, objdump), paths):
            for name, lines in found.items():
                out[name].append(lines)
    return {name: sorted(rows) for name, rows in out.items()}


def front_end(text):
    """(the functions that a module defines, each function to the ones that name it) ahead of each optimization."""
    defined, users = set(), collections.defaultdict(set)
    for name, body in re.findall(r"^define [^\n]*?@([\w.$]+)\((.*?)^\}$", text, re.M | re.S):
        defined.add(name)
        for other in set(re.findall(r"@([\w.$]+)", body)) - {name}:
            users[other].add(name)
    return defined, users


def ir_of_source(row, folder, objdump):
    """The IR of one source: (its problems, its functions, the text, what the front end says)."""
    source, direct, words, where = row
    stem = os.path.join(folder, source.replace("/", "_")[:-2])
    at = words.index("-o")
    plain = [word for index, word in enumerate(words) if index not in (at, at + 1) and word != "-c"]
    subprocess.run(plain[:1] + TO_IR + plain[1:] + ["-o", stem + ".bc"], cwd=where, check=True, stderr=subprocess.DEVNULL)
    kept = [word for word in plain[1:] if re.match(r"-(?:O|g|m|f)", word)]
    for way, end in ((TO_TEXT, ".ll"), (["-c"], ".o")):
        subprocess.run(plain[:1] + way + kept + FROM_IR + [stem + ".bc", "-o", stem + end], cwd=where, check=True, stderr=subprocess.DEVNULL)
    first = subprocess.run(plain[:1] + TO_TEXT + plain[1:] + FROM_IR + ["-o", "-"], cwd=where, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, check=True)
    one, other = listing(objdump, direct), listing(objdump, stem + ".o")
    wrong = ["%s:%s has other instructions from its IR" % (source, name) for name in sorted(set(one) | set(other)) if one.get(name) != other.get(name)]
    with open(stem + ".ll", encoding="utf-8") as handle:
        return wrong, len(one), source, handle.read(), front_end(first.stdout.decode("utf-8", "replace"))


def ir(build, out, objdump, paths=None):
    """(the functions whose instructions the IR does not give, the IR of each source, what the front end says of them)."""
    folder = os.path.join(out, "ir" + group_of(build))
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    with concurrent.futures.ProcessPoolExecutor(os.cpu_count() or 2) as pool:
        rows = [row for row in commands(build) if paths is None or row[0] in paths]
        done = list(pool.map(functools.partial(ir_of_source, folder=folder, objdump=objdump), rows))
    problems = [wrong for one in done for wrong in one[0]]
    defined, users = set(), collections.defaultdict(set)
    for one in done:
        defined |= one[4][0]
        for name, those in one[4][1].items():
            users[name] |= those
    print("ir        %-15s %5d functions, %d that the IR does not give" % (name_of(build), sum(one[1] for one in done), len(problems)))
    return problems, {one[2]: one[3] for one in done}, (defined, users)


def lowered_from(modules, words, folder):
    """The objects that the code generator alone makes of the modules of an LTO link."""
    level = [word for word in words if re.match(r"-(?:O\w*|g|m32|m64)$", word)]
    out = [os.path.join(folder, "lowered%d.o" % at) for at in range(len(modules))]

    def one(at):
        subprocess.run([words[0], "-c", "-x", "ir"] + level + ["-fPIE", "-ffunction-sections", "-fdata-sections"] + FROM_IR +
                       [modules[at], "-o", out[at]], check=True, stderr=subprocess.DEVNULL)

    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        list(pool.map(one, range(len(modules))))
    return out


def is_native(build, word):
    """An object or an archive of machine code. The IR of the others is in the modules."""
    if not word.endswith((".o", ".a")):
        return False
    with open(os.path.join(build, word), "rb") as handle:
        return b"BC\xc0\xde" not in handle.read()


def harness_from_ir(build, out):
    """A folder with the two harnesses, each one linked from the modules that its LTO link saved."""
    folder = os.path.join(out, "lto", name_of(build) + "-ir")
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(os.path.join(folder, "test"))
    words, problems = commands(build)[0][2], []
    for program, _ in REPLAYS:
        done = subprocess.run(["ninja", "-C", build, "-t", "commands", program], stdout=subprocess.PIPE, check=True)
        link = shlex.split(done.stdout.decode().strip().splitlines()[-1])
        link = link[link.index("&&") + 1:] if "&&" in link else link
        link = link[:link.index("&&")] if "&&" in link else link
        for old in modules_of(build):
            os.remove(old)
        at = link.index("-o")
        saved = os.path.join(folder, program)
        os.makedirs(saved)
        subprocess.run(link[:at + 1] + [os.path.join(saved, "whole"), "-Wl,-plugin-opt=save-temps"] + link[at + 2:], cwd=build, check=True)
        modules = modules_of(build) + modules_of(saved)
        rest = [word for word in link if word.startswith("-l") or word == "-pthread" or is_native(build, word)]
        done = subprocess.run([words[0]] + lowered_from(modules, words, saved) + rest + ["-o", os.path.join(folder, "test", program)],
                              cwd=build, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if not modules or done.returncode:
            problems.append("%s: %s does not link from its IR: %s" % (name_of(build), program, done.stdout.decode()[-300:]))
    return folder, problems


def ir_of_image(build, image, objdump):
    """The same for an LTO build: each module before the code generator, and the objects after it."""
    folder = os.path.dirname(image)
    before = modules_of(build)
    after = [os.path.join(folder, name) for name in sorted(os.listdir(folder)) if re.match(r"image\.lto\.o\d*$", name)]
    if not before or len(before) != len(after):
        return ["%s: the link gives %d modules and %d objects" % (name_of(build), len(before), len(after))]
    one, other = together(objdump, after), together(objdump, lowered_from(before, commands(build)[0][2], folder))
    tied = sum(one[name] != other.get(name) for name in one)
    print("ir        %-15s %5d functions, %d with a tie that broke the other way" % (name_of(build), len(one), tied))
    return ["%s: %s is in the object or in the IR, and not in both" % (name_of(build), name) for name in sorted(set(one) ^ set(other))]


def ir_function(text, name):
    found = re.search(r"^define [^\n]*@%s\(.*?^\}$" % re.escape(name), text, re.M | re.S)
    return found.group(0) if found else ""


# ---------------------------------------------------------------------------
# code
# ---------------------------------------------------------------------------


def functions_by_line(paths=None):
    """(path, line) of src/, or of the files in @p paths, to the function that has the line."""
    out = {}
    for folder, _, names in os.walk(os.path.join(ROOT, "src")):
        for name in names:
            path = os.path.join(folder, name)
            place = os.path.relpath(path, ROOT).replace(os.sep, "/")
            for item in tracecode.items(rfc.read(path)) if paths is None or place in paths else ():
                if item.kind == "function":
                    out.update({(place, line): item.name for line in range(item.first, item.last + 1)})
    return out


def attributed(objdump, path, by_line):
    """(the source function, the symbol that holds it, the instruction) of each instruction of an object.

    The function is the innermost one that the line table names. It is "" for a line of MMgr, and None for no line.
    """
    done = subprocess.run([objdump, "-d", "-l", "--no-show-raw-insn", "--no-leading-addr", path], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True)
    symbol, function = "", None
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        head = re.match(r"^\s*(?:[0-9a-f]+\s+)?<([^>]+)>:\s*$", line)
        if head:
            symbol, function = head.group(1), None
            continue
        place = re.match(r"^; (/.*):(\d+)(?: \(discriminator \d+\))?\s*$", line)
        if place:
            name = os.path.relpath(place.group(1), ROOT).replace(os.sep, "/")
            function = by_line.get((name, int(place.group(2))), "") if place.group(2) != "0" else None
        elif line[:1] in " \t" and line.strip() and symbol:
            yield function, symbol, without_places(line)


plain_name = units.without_copy


def code(build, images, by_line, objdump, paths=None):
    """The instructions of each function of src/, each with the symbol that holds it, and the ones with no source.

    A compiler can move an instruction to where two lines meet, and it then has no line. It is of the function that holds it.
    """
    own, found, lost = set(by_line.values()), collections.defaultdict(list), []
    for source, path in objects_of(build, images, paths):
        for function, symbol, instruction in attributed(objdump, path, by_line):
            holder = plain_name(symbol)
            if function is None and holder in own:
                function = holder
            if function:
                found[function].append((symbol, instruction))
            elif function is None and source != "image" and not is_filler(instruction):
                lost.append("%s: %s in %s has no source" % (source, instruction, symbol))
    return found, lost


# ---------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------


def clauses_of(matrix, own):
    """(clause, its text, the functions that carry it) of each clause with linked code in the functions @p own."""
    out = []
    for ident, row in sorted(matrix.rows.items()):
        items = matrix.tree.executes(row.code) if row.code else ()
        names = sorted({item.rpartition(":")[2] for item in items} & own)
        if names:
            out.append((ident, row.clause.text, names))
    return out


def holders(name, functions, calls):
    """The nearest callers of a function with no instruction of its own that have some. The function is folded into them."""
    seen, ahead, out = {name}, [name], set()
    while ahead and not out:
        ahead = sorted({user for one in ahead for user in calls.get(one, ())} - seen)
        seen |= set(ahead)
        out = {one for one in ahead if functions.get(one)}
    return sorted(out)


def write_audit(out, matrix, clauses, found, texts, front):
    """One file for each function that carries a clause."""
    folder = os.path.join(out, "audit")
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    carried = collections.defaultdict(list)
    for ident, text, names in clauses:
        for name in names:
            carried[name].append((ident, text))
    for name, rows in carried.items():
        path = matrix.tree.where[name].rpartition(":")[0]
        parts = ["%s:%s" % (path, name), ""]
        parts += ["%s\n    %s" % row for row in rows]
        for group, by_path in texts.items():
            body = ir_function(by_path.get(path, ""), name)
            parts += ["", "== IR%s" % group, body or "(it is in the IR of its callers)"]
        for build, functions in found.items():
            defined, calls = front[group_of(build)]
            held = holders(name, functions, calls) if name in defined and not functions.get(name) else []
            parts += ["", "== %s, %d instructions%s" % (build, len(functions.get(name, ())), ", folded into " + " ".join(held) if held else "")]
            inside = None
            for symbol, instruction in functions.get(name, ()):
                if symbol != inside:
                    parts.append("  in %s:" % symbol)
                    inside = symbol
                parts.append("    " + instruction)
        with open(os.path.join(folder, name + ".txt"), "w", encoding="utf-8") as handle:
            handle.write("\n".join(parts) + "\n")
    return len(carried)


def state_of(names, build, functions, front):
    """The instructions of some functions in a build, or the callers that they are folded into, or nothing."""
    count = sum(len(functions.get(name, ())) for name in names)
    defined, calls = front[group_of(build)]
    held = sorted({one for name in names if name in defined for one in holders(name, functions, calls)}) if not count else []
    return str(count) if count else "in " + " ".join(held) if held else ""


def write_tables(out, clauses, found, front):
    builds = list(found)
    with open(os.path.join(out, "functions.tsv"), "w", encoding="utf-8") as handle:
        handle.write("\t".join(["function"] + builds) + "\n")
        for name in sorted({name for one in found.values() for name in one}):
            handle.write("\t".join([name] + [str(len(found[build].get(name, ()))) for build in builds]) + "\n")
    with open(os.path.join(out, "clauses.tsv"), "w", encoding="utf-8") as handle:
        handle.write("\t".join(["clause", "functions"] + builds) + "\n")
        for ident, _, names in clauses:
            handle.write("\t".join([ident, " ".join(names)] + [state_of(names, build, found[build], front) for build in builds]) + "\n")


def clause_problems(clauses, found, front):
    """A clause with a build in each group that has no code for it."""
    out = []
    for ident, _, names in clauses:
        absent = {group: [build for build in found if group_of(build) == group and not state_of(names, build, found[build], front)]
                  for group in front}
        if all(absent.values()):
            out.append("%s: %s has no code in %s" % (ident, " ".join(names), " ".join(sorted(sum(absent.values(), [])))))
    return out


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


def group_of(build):
    return OLDER if name_of(build).endswith(OLDER) else ""


def group_checked(mine, parts, seeds, out, objdump, paths):
    """(what is wrong, the image of each LTO build, the IR of each source, what the front end says) of one group."""
    problems, images, from_ir, texts, front = [], {}, [], {}, (set(), {})
    plain = [build for build in mine if not is_lto(build)]
    clang = [build for build in mine if "clang" in os.path.basename(commands(build)[0][2][0])]
    if not plain or not set(plain) & set(clang):
        raise SystemExit("verify: a group needs a build with no LTO, and one of Clang with no LTO")
    for build in filter(is_lto, mine if set(parts) & {"ir", "code"} else []):
        image, wrong = image_of(build, symbol_table(plain[0]), out)
        problems += wrong
        if image:
            images[build] = image
    for build in clang if set(parts) & {"ir", "code"} else []:
        if build in plain:
            wrong, texts, front = ir(build, out, objdump, paths)
            problems += wrong
        elif build in images and "ir" in parts:
            problems += ir_of_image(build, images[build], objdump)
            if "behavior" in parts:
                made, wrong = harness_from_ir(build, out)
                from_ir.append(made)
                problems += wrong
    if "behavior" in parts:
        problems += behavior(mine + from_ir, seeds)
    return problems, images, texts, front


def units_checked(builds, images, out, objdump, picked, every, with_ghidra, named):
    """The files of each unit, from the objects of each build and from the image of each LTO build."""
    listings, sources, owners = {}, {}, collections.defaultdict(dict)
    names = {every[one] for one in picked}
    for build in sorted(builds, key=is_lto):
        if not is_lto(build):
            rows = [row for row in commands(build) if row[0] in names]
            with concurrent.futures.ProcessPoolExecutor(os.cpu_count() or 2) as pool:
                found = dict(zip([row[0] for row in rows], pool.map(functools.partial(listing, objdump), [row[1] for row in rows])))
            listings[name_of(build)] = {one: found.get(every[one], {}) for one in picked}
            sources[name_of(build)] = {row[0]: (row[1], row[2], row[3]) for row in rows}
            owners[group_of(build)] = owners[group_of(build)] or units.owners_of(found, every)
        elif build in images:
            listings[name_of(build)] = units.of_image(listing(objdump, images[build]), owners[group_of(build)], plain_name)
    return units.write(out, picked, every, {name_of(one): listings[name_of(one)] for one in builds if name_of(one) in listings}, sources, with_ghidra, named)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out")
    ap.add_argument("build", nargs="+")
    ap.add_argument("--part", action="append", choices=PARTS, help="this part alone, for a person who looks for a fault")
    ap.add_argument("--seeds", action="store_true", help="leave the mutated inputs out")
    ap.add_argument("--module", action="append", metavar="UNIT", help="this unit of src/ alone, any number of times")
    ap.add_argument("--tag", action="append", metavar="FOLDER", help="the units of this folder of src/ alone, any number of times")
    ap.add_argument("--no-ghidra", action="store_true", help="with a unit or a tag: leave Ghidra out")
    args = ap.parse_args()
    parts = args.part or PARTS
    named = bool(args.module or args.tag)
    every = units.units_of()
    picked = units.chosen(args.module, args.tag, every)
    paths = {every[one] for one in picked} if named else None
    builds = [os.path.abspath(one) for one in args.build]
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    objdump, problems, texts, front, images = objdump_name(), [], {}, {}, {}
    for group in sorted({group_of(build) for build in builds}):
        wrong, more, texts[group], front[group] = group_checked([one for one in builds if group_of(one) == group], parts, args.seeds, out, objdump, paths)
        problems += wrong
        images.update(more)
    if "code" in parts:
        matrix = tracematrix.Matrix(tracematrix.read_corpus(), tracematrix.read_tree(), tracematrix.read_register(rfc.read(tracematrix.REGISTER)))
        found, by_line = {}, functions_by_line(paths)
        clauses = clauses_of(matrix, set(by_line.values()))
        there = [one for one in builds if one in images or not is_lto(one)]
        with concurrent.futures.ProcessPoolExecutor(min(len(there), os.cpu_count() or 2)) as pool:
            ends = [pool.submit(code, build, images, by_line, objdump, paths) for build in there]
            for build, end in zip(there, ends):
                found[name_of(build)], lost = end.result()
                problems += ["%s: %s" % (name_of(build), one) for one in lost]
        absent = clause_problems(clauses, found, front)
        problems += absent
        write_tables(out, clauses, found, front)
        count = write_audit(out, matrix, clauses, found, texts, front)
        print("code      %d clauses in %d functions, %d with no code" % (len(clauses), count, len(absent)))
        for build, functions in found.items():
            print("          %-15s %7d instructions" % (build, sum(len(rows) for rows in functions.values())))
    if "units" in parts:
        problems += units_checked(builds, images, out, objdump, picked, every, named and not args.no_ghidra, named)
    with open(os.path.join(out, "problems.txt"), "w", encoding="utf-8") as handle:
        handle.write("".join(one + "\n" for one in problems))
    for one in problems[:60]:
        print(one)
    print("%d failures" % len(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
