#!/usr/bin/env python3
# idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The bound of each public entry: docs/wcet.tsv, and the tables of docs/wcet.md.

  wcet.py --check            fail where the register, the TSV or the document is not what src/ gives
  wcet.py --write            write the two files, with the times that the TSV has
  wcet.py --write --times D  the same, with the times of the folder that test/wcet/run.py wrote
  wcet.py --entry NAME       the ceilings, the path and the formula of one entry, such as Tick.drain
  wcet.py --graph BUILD      fail for a call that GCC has in its -fcallgraph-info files, and that this tool does not see

The bound of an entry is the number of turns that its loops can make, with the loops of each function that it calls. A turn
of an outer loop pays for each ceiling inside it. Each arm of an if counts, so the bound is above what one call can do.
A pointer of the caller has its own time: the driver, and the source of random octets.
"""
import argparse
import ast
import collections
import operator
import os
import re
import struct
import sys

import wcet_code
from objects import EDGE, short

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REGISTER, TSV, PAGE = "tools/dev_env/wcet_loops.txt", "docs/wcet.tsv", "docs/wcet.md"
KINDS = {
    "define": "a define of `src/idemip_config.h` or of the module, so a build sets it or can read it",
    "constant": "a number that the algorithm fixes, such as the bits of a word",
    "table": "the largest value in a table of parameters that is constant, such as the rounds of AES-256",
    "packet": "the octets of a message that came in, `n`, or a field of it",
    "config": "a count in the configuration that the application gives",
    "caller": "the octets or the entries that the caller gives, `n`",
    "chance": "none. The standard draws again until a number is good, and the ceiling has a small chance to be passed",
}
COLUMNS = ("entry", "function", "file", "classes", "ceilings", "path", "formula", "turns", "outside", "worst_ns", "case")
MEASURED = 2  # the last columns are of a machine
SIZES = {"embed_word": 4, "embed_bool": 1}
COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.Gt: operator.gt, ast.LtE: operator.le,
           ast.GtE: operator.ge}
BINARY = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.floordiv, ast.Mod: operator.mod,
          ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.BitAnd: operator.and_, ast.BitOr: operator.or_}
# The functions whose one count of octets is an argument, with its place. A call that gives a constant there has its own bound.
SIZED = {"idemip_bytes_eq": 2, "idemip_bytes_zero": 1, "idemip_mix": 3, "idemip_mix_octet": 2}
FLOOR = 1000  # nanoseconds. A shorter call has more of the clock in it than of the entry
TERMS = 6  # the terms of a formula in the TSV. --entry has them all
OCTETS = 1500  # `n` for the value of a formula: one Ethernet payload

LINE = re.compile(r"^(\w+) \| (.+) \| (%s) \| ([^|]+?)(?: \| ([^|]+))?$" % "|".join(KINDS))
Said = collections.namedtuple("Said", "kind ceiling value mode why text")


def said(kind, text, why):
    ceiling, _, value = [one.strip() for one in text.partition(" : ")]
    mode = re.match(r"^(?:(all|once) )?(.*)$", ceiling)
    return Said(kind, mode.group(2), value, mode.group(1) or "", why, mode.group(2))


def register(root):
    """(path, function, head) to its line, and the lines that are not in the form."""
    out, bad, path = {}, [], ""
    with open(os.path.join(root, REGISTER), encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if line.startswith("["):
                path = line[1:-1]
            elif line and not line.startswith("#"):
                # The head of a loop can have the bar of C, so the class is what divides the line.
                found = LINE.match(line)
                parts = [one for one in found.groups() if one is not None] if found else []
                if not parts:
                    bad.append("%s:%d: not a function, a head, a class, a ceiling and a reason" % (REGISTER, number))
                    continue
                if parts[2] != "define" and len(parts) != 5:
                    bad.append("%s:%d: a loop that no define bounds needs its reason" % (REGISTER, number))
                line = said(parts[2], parts[3], parts[4] if len(parts) == 5 else "")
                # Two loops of a function can have one head. The key has no place, so they must have one ceiling too.
                if out.setdefault((path, parts[0], parts[1]), line)[:4] != line[:4]:
                    bad.append("%s:%d: %s has two loops with one head and two ceilings" % (REGISTER, number, parts[0]))
    return out, bad


def spans(code):
    """(function, place of the call, called function, its size as a text) for each call of a span whose size is no constant."""
    values, out = Values(code), []
    for bodies in code.functions.values():
        for one in bodies:
            for at, key in code.calls(one):
                if key[1] in SIZED:
                    size = wcet_code.argument(one.text, at, SIZED[key[1]])
                    if size and not constant_size(values, size, one.path):
                        out.append((one, at, key[1], size))
    return out


def constant_size(values, size, path):
    """The size without its casts, where it is a constant of the file, or an empty text."""
    size = wcet_code.simple(size)
    try:
        return size if wcet_code.is_constant(size) and values.of(size, path) >= 0 else ""
    except (KeyError, SyntaxError, ValueError):
        return ""


def ceilings(code, root):
    """The ceiling of each loop and of each size that the register has, and what is wrong with the register."""
    lines, bad = register(root)
    out, used = {}, set()
    for one, _, name, size in spans(code):
        key = (one.path, one.name, "size %s %s" % (name, size))
        if key in lines:
            out[key] = lines[key]
            used.add(key)
    for one in code.all_loops():
        key = (one.path, one.function, one.head)
        if one.ceiling:
            kind = "define" if re.search(r"[A-Z]{2}", one.ceiling.replace("UINT", "")) else "constant"
            out[key] = said(kind, one.ceiling, "")
            if key in lines:
                bad.append("%s: %s has its ceiling in its head: %s" % (one.path, one.function, one.head))
                used.add(key)
        elif key in lines:
            out[key] = lines[key]
            used.add(key)
        else:
            bad.append("%s:%d %s: a loop with no ceiling: %s" % (one.path, one.line, one.function, one.head))
    bad += ["%s: %s has no such loop: %s" % key for key in lines if key not in used]
    return out, bad


# --- the value of an expression -------------------------------------------------------------------


class Values:
    """What the defines of src/ are at the default sizes, for a machine word of 32 bits."""

    def __init__(self, code):
        self.code = code
        self.known, self.whole = {}, {}

    def text(self, name, path):
        return self.code.macros[path].get(name)

    def member(self, name):
        """The value of a name with no define: a feature, which is on, or a member of an enumeration that counts from 0."""
        if name.startswith("IDEMIP_ENABLE_"):
            return "1"
        for text in self.code.files.values():
            for body in re.findall(r"EMBED_ENUM\w*\(\s*\w+\s*,(.*?)\);", text, re.S):
                members = [one.strip() for one in body.split(",") if one.strip()]
                if name in members and not any("=" in one for one in members[1:]):
                    return str(members.index(name))
        return None

    def of(self, expression, path):
        if (expression, path) not in self.whole:
            self.whole[(expression, path)] = self.result(expression, path)
        return self.whole[(expression, path)]

    def result(self, expression, path):
        text = re.sub(r"EMBED_SIZEOF\s*\(\s*(\w+)\s*\)", lambda m: str(SIZES[m.group(1)]), expression)
        text = re.sub(r"\bn\b", str(OCTETS), wcet_code.simple(text))
        return self.number(ast.parse(self.python(text), mode="eval").body, path)

    @staticmethod
    def python(text):
        """An expression of C as one of Python. The choice of a word comes in the form `(a) ? b : c`."""
        text = re.sub(r"\b(0x[0-9A-Fa-f]+|\d+)[uUlL]+\b", r"\1", wcet_code.CAST.sub("", text.replace("\\\n", " ")))
        choice = re.match(r"^\s*\(?\s*\((.*?)\)\s*\?\s*(.*?)\s*:\s*(.*?)\)?\s*$", text, re.S)
        if choice:
            text = "(%s) if (%s) else (%s)" % (choice.group(2), choice.group(1), choice.group(3))
        return " ".join(text.split()).replace("&&", " and ").replace("||", " or ")

    def number(self, node, path):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            key = (path, node.id)
            if key not in self.known:
                text = {"EMBED_WORD_BITS": "32"}.get(node.id) or self.text(node.id, path) or self.member(node.id)
                if text is None:
                    raise KeyError("%s: %s has no value" % (path, node.id))
                self.known[key] = self.of(text, path)
            return self.known[key]
        if isinstance(node, ast.IfExp):
            return self.number(node.body if self.number(node.test, path) else node.orelse, path)
        if isinstance(node, ast.Compare):
            left, right = self.number(node.left, path), self.number(node.comparators[0], path)
            return COMPARE[type(node.ops[0])](left, right)
        if isinstance(node, ast.BinOp):
            left, right = self.number(node.left, path), self.number(node.right, path)
            return BINARY[type(node.op)](left, right)
        if isinstance(node, ast.BoolOp):
            some = [self.number(one, path) for one in node.values]
            return int(all(some) if isinstance(node.op, ast.And) else any(some))
        if isinstance(node, ast.Call) and self.text(node.func.id, path) is not None:
            body = self.text(node.func.id, path)
            for name, value in zip(self.code.parameters[node.func.id], node.args):
                body = re.sub(r"\b%s\b" % name, str(self.number(value, path)), body)
            return self.of(body, path)
        raise ValueError("%s: no value for %s" % (path, ast.dump(node)))


# --- a formula: a sum of products -----------------------------------------------------------------


def plus(one, other, times=1):
    out = collections.Counter(one)
    for key, value in other.items():
        out[key] += value * times
    return {key: value for key, value in out.items() if value}


def product(one, other):
    out = collections.Counter()
    for left, by in one.items():
        for right, times in other.items():
            out[tuple(sorted(left + right))] += by * times
    return {key: value for key, value in out.items() if value}


def terms(expression, path):
    """An expression as a sum of products. A quotient or a shift is one name with its file, because a module has its own defines."""
    def of(node):
        if isinstance(node, ast.Constant):
            return {(): node.value}
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            return plus(of(node.left), of(node.right), 1 if isinstance(node.op, ast.Add) else -1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            return product(of(node.left), of(node.right))
        return {((ast.unparse(node), path),): 1}

    text = re.sub(r"EMBED_SIZEOF\s*\(\s*(\w+)\s*\)", r"sizeof_\1", expression)
    return of(ast.parse(Values.python(text), mode="eval").body)


Cost = collections.namedtuple("Cost", "turns terms path ceilings outside")


class Costs:
    """The turns of each function with all that it calls, one time for each function."""

    def __init__(self, code, tops):
        self.code, self.tops, self.values = code, tops, Values(code)
        self.done, self.busy = {}, []

    def of(self, key):
        if key not in self.done:
            if key in self.busy:
                raise ValueError("a function calls itself: " + " > ".join(name for _, name in self.busy + [key]))
            self.busy.append(key)
            # A function with an arm for each build has more than one body, and the dearest one counts.
            self.done[key] = max((self.body(one) for one in self.code.functions[key]), key=lambda one: one.turns)
            self.busy.pop()
        return self.done[key]

    def sized(self, one, at, key):
        """The cost of a call. Where it gives a constant number of octets, that number takes the place of `n`."""
        cost = self.of(key)
        if key[1] not in SIZED:
            return cost
        given = wcet_code.argument(one.text, at, SIZED[key[1]])
        said_size = self.tops.get((one.path, one.name, "size %s %s" % (key[1], given)))
        size = said_size.ceiling if said_size else constant_size(self.values, given, one.path)
        if not size:
            return cost  # the size is of the message or of the caller, so the bound is the one with n
        place = (key, size, one.path)
        if place not in self.done:
            text = re.sub(r"EMBED_SIZEOF\s*\(\s*(\w+)\s*\)", r"sizeof_\1", size)
            formula, turns = {}, 0
            for names, times in cost.terms.items():
                names = tuple(sorted((re.sub(r"\bn\b", "(%s)" % text if re.search(r"\W", text) else text, name), one.path) for name, _ in names))
                formula = plus(formula, {names: times})
                value = times
                for name, path in names:
                    value *= self.values.of(shown(name), path)
                turns += value
            seen = collections.OrderedDict(((kind if text == new else "define", new), None) for kind, text, new in
                                           ((kind, text, re.sub(r"\bn\b", size, text)) for kind, text in cost.ceilings))
            self.done[place] = cost._replace(turns=turns, terms=formula, ceilings=seen)
        return self.done[place]

    def body(self, one):
        loops = self.code.loops[(one.path, one.begin)]
        factor = {}  # what the turns of the loops around a loop multiply, with its own
        paid = {}  # the same for a call in the loop, which a loop of arms makes one time
        turns, formula, seen, own = 0, {}, collections.OrderedDict(), 0
        for loop in loops:
            top = self.tops[(loop.path, loop.function, loop.head)]
            count, sums = self.values.of(top.ceiling, one.path), terms(top.ceiling, one.path)
            around = [other for other in loops if other.begin < loop.begin and loop.end <= other.end]
            before = (1, {(): 1})
            if around and top.mode != "all":
                before = paid[max(around, key=lambda other: other.begin).begin]
                count, sums = count * before[0], product(sums, before[1])
            factor[loop.begin] = (count, sums)
            paid[loop.begin] = before if top.mode == "once" else factor[loop.begin]
            turns, formula = turns + count, plus(formula, sums)
            seen[(top.kind, top.text)] = None
        own, best, outside = turns, (0, None), set()
        for at, _ in self.code.pointers(one):
            outside.add(one.name)
        for at, key in self.code.calls(one):
            cost = self.sized(one, at, key)
            around = [loop for loop in loops if loop.begin <= at < loop.end]
            count, sums = paid[max(around, key=lambda loop: loop.begin).begin] if around else (1, {(): 1})
            turns += count * cost.turns
            formula = plus(formula, product(sums, cost.terms))
            seen.update(cost.ceilings)
            outside |= cost.outside
            if count * cost.turns > best[0]:
                best = (count * cost.turns, key)
        way = (one.name,) + (self.of(best[1]).path if best[1] and best[0] > own else ())
        return Cost(turns, formula, way, seen, outside)


def shown(name):
    return re.sub(r"\bsizeof_(\w+)", r"EMBED_SIZEOF(\1)", name)


def formula_text(costs, cost, most=0):
    """The sum of products, the largest term first."""
    def value(item):
        out = item[1]
        for name, path in item[0]:
            out *= costs.values.of(shown(name), path)
        return out

    parts = []
    rows = sorted(cost.terms.items(), key=lambda item: (-value(item), [one[0] for one in item[0]]))
    for names, times in rows[:most or None]:
        words = [str(abs(times))] if abs(times) != 1 or not names else []
        for (name, _), power in collections.Counter(names).items():
            text = shown(name) if re.match(r"^\w+(?:\(\w+\))?$", shown(name)) else "(%s)" % shown(name)
            words.append(text + ("^%d" % power if power > 1 else ""))
        parts.append((" - " if times < 0 else " + ") + " * ".join(words))
    text = "".join(parts)
    text = text[3:] if text.startswith(" + ") else text.strip()
    return (text or "0") + (" + %d terms" % (len(rows) - most) if most and len(rows) > most else "")


# --- the files ------------------------------------------------------------------------------------


def rows_of(root, most=TERMS):
    """The rows of the TSV with no time, and what is wrong. A formula has @p most terms, and 0 is all of them."""
    code = wcet_code.Code(root)
    tops, bad = ceilings(code, root)
    if bad:
        return [], bad
    costs = Costs(code, tops)
    out = []
    for (unit, entry), function in sorted(code.entries.items(), key=lambda one: (code.shared[one[1]], one[0])):
        cost = costs.of(code.place("", function))
        out.append({
            "entry": "%s.%s" % (unit, entry), "function": function, "file": code.shared[function],
            "classes": " ".join(one for one in KINDS if any(kind == one for kind, _ in cost.ceilings)) or "none",
            "ceilings": "; ".join(sorted({text for _, text in cost.ceilings})) or "no loop",
            "path": " > ".join(cost.path), "formula": formula_text(costs, cost, TERMS), "turns": str(cost.turns),
            "outside": " ".join(sorted(cost.outside)) or "-", "worst_ns": "-", "case": "-",
            "short": formula_text(costs, cost, 3)})
    return out, []


def read_tsv(root):
    path = os.path.join(root, TSV)
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as handle:
        lines = [line.rstrip("\n").split("\t") for line in handle if not line.startswith("#")]
    return {line[0]: dict(zip(COLUMNS, line)) for line in lines[1:]}


def times_of(folder):
    """The worst time of each function over the programs, with the case."""
    with open(os.path.join(folder, "names.txt"), encoding="utf-8") as handle:
        names = handle.read().split()
    out = {}
    for name in sorted(os.listdir(os.path.join(folder, "out"))):
        if name.endswith(".rows"):
            with open(os.path.join(folder, "out", name), "rb") as handle:
                for entry, _, ns, case in struct.iter_unpack("III116s", handle.read()):
                    if entry < len(names) and ns >= out.get(names[entry], (-1,))[0]:
                        program, _, inside = name[:-5].partition("@")
                        text = (program + "." + case.split(b"\0")[0].decode()).rstrip(".")
                        out[names[entry]] = (ns, text + (" (inside)" if inside else ""))
    return out


def tsv_text(rows, machine):
    head = ["# Written by tools/dev_env/wcet.py. docs/wcet.md has the meaning of each column.",
            "# The last two columns are of one machine: " + machine]
    return "\n".join(head + ["\t".join(COLUMNS)] + ["\t".join(row[one] for one in COLUMNS) for row in rows]) + "\n"


def tables(rows):
    """The generated part of the document: one table for each folder of src/."""
    groups = collections.OrderedDict()
    for row in rows:
        folder = row["file"].split("/")[1:-1]
        groups.setdefault("/".join(folder) or "base", []).append(row)
    out = []
    for name, some in groups.items():
        out += ["", "### %s" % name, "",
                "| Entry | Worst-case path | Ceilings of its loops | Class | Turns | Largest terms | Seen, ns |",
                "| --- | --- | --- | --- | ---: | --- | ---: |"]
        for row in some:
            cells = (row["entry"], row["path"], row["ceilings"], row["classes"], "{:,}".format(int(row["turns"])), row["short"],
                     row["worst_ns"])
            out.append("| `%s` | `%s` | %s | %s | %s | `%s` | %s |" % (
                cells[0], cells[1], "`%s`" % cells[2].replace("; ", "`, `").replace("|", "\\|") if cells[2] != "no loop" else cells[2],
                cells[3].replace(" ", ", "), cells[4], cells[5].replace("|", "\\|"), cells[6]))
    return "\n".join(out).strip("\n") + "\n"


def page_text(root, rows):
    with open(os.path.join(root, PAGE), encoding="utf-8", newline="") as handle:
        text = handle.read().replace("\r\n", "\n")
    begin, end = "<!-- begin: entries -->\n", "<!-- end: entries -->"
    if text.count(begin) != 1 or text.count(end) != 1:
        raise SystemExit("%s: the marks of the generated part are not there" % PAGE)
    return text[: text.index(begin) + len(begin)] + "\n" + tables(rows) + "\n" + text[text.index(end):]


def machine_of(root):
    path = os.path.join(root, TSV)
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            found = re.search(r"are of one machine: (.*)", handle.read())
        return found.group(1) if found else "none"
    return "none"


def against(rows, old, found, factor):
    """The times of another run against the TSV. The two machines are not the same, so the factor is wide."""
    bad, compared = [], 0
    if not found:
        bad.append("the folder has no time")
    for row in rows:
        have = old.get(row["entry"], {}).get("worst_ns", "-")
        if row["function"] in found:
            ns, case = found[row["function"]]
            if have == "-":
                bad.append("%s has no time in %s: %s calls it" % (row["entry"], TSV, case))
                continue
            compared += 1
            if ns > factor * max(int(have), FLOOR):
                bad.append("%s took %d ns in %s, and %s has %s" % (row["entry"], ns, case, TSV, have))
        elif have != "-":
            bad.append("%s has a time in %s, and no program calls it" % (row["entry"], TSV))
    print("\n".join(bad + ["%d entries compared, %d out of their time" % (compared, len(bad))]))
    return 1 if bad else 0


def reach_of(code):
    """Each function to all the functions that it can reach, by their names."""
    direct = collections.defaultdict(set)
    for key, bodies in code.functions.items():
        for one in bodies:
            direct[key[1]] |= {name for _, (_, name) in code.calls(one)}
    out = {}
    for name in direct:
        seen, ahead = set(), list(direct[name])
        while ahead:
            other = ahead.pop()
            if other not in seen:
                seen.add(other)
                ahead += direct.get(other, ())
        out[name] = seen
    return out


def graph(build):
    """The calls of the compiler against the ones of this tool. The compiler can put a function into its caller, so a call of
    the object code must be one that the source reaches, and it need not be a direct one."""
    code = wcet_code.Code(ROOT)
    reach, edges = reach_of(code), set()
    for folder, _, names in os.walk(build):
        for name in names:
            if name.endswith(".ci"):
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as handle:
                    edges |= {tuple(short(one) for one in edge) for edge in EDGE.findall(handle.read())}
    inside = [(one, other) for one, other in sorted(edges) if one in reach and other in reach]
    bad = ["%s calls %s in the object code, and the source that this tool reads does not" % edge
           for edge in inside if edge[1] not in reach[edge[0]] and edge[0] != edge[1]]
    if not inside:
        bad.append("the build has no call graph: it needs GCC and -fcallgraph-info")
    print("\n".join(bad + ["%d calls of the compiler, %d that the tool does not see" % (len(inside), len(bad))]))
    return 1 if bad else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--times", metavar="FOLDER")
    parser.add_argument("--entry")
    parser.add_argument("--graph", metavar="BUILD")
    parser.add_argument("--against", metavar="FOLDER", help="fail for an entry of the folder that is --factor times over the TSV")
    parser.add_argument("--factor", type=int, default=10)
    a = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    if a.graph:
        return graph(a.graph)
    try:
        rows, bad = rows_of(ROOT, 0 if a.entry else TERMS)
    except (KeyError, ValueError) as why:
        rows, bad = [], [str(why.args[0])]
    if not rows and not bad:
        bad.append("src/ has no entry")
    if bad:
        print("\n".join(bad))
        return 1
    if a.entry:
        for row in rows:
            if row["entry"] == a.entry:
                print("\n".join("%-9s %s" % (one, row[one]) for one in COLUMNS))
                return 0
        print("no entry has the name " + a.entry)
        return 1
    old, machine = read_tsv(ROOT), machine_of(ROOT)
    if a.against:
        return against(rows, old, times_of(a.against), a.factor)
    if a.times:
        found = times_of(a.times)
        with open(os.path.join(a.times, "machine.txt"), encoding="utf-8") as handle:
            machine = handle.read().strip()
        for row in rows:
            if row["function"] in found:
                row["worst_ns"], row["case"] = str(found[row["function"]][0]), found[row["function"]][1]
    else:
        for row in rows:
            for one in COLUMNS[-MEASURED:]:
                row[one] = old.get(row["entry"], {}).get(one, "-")
    texts = {TSV: tsv_text(rows, machine), PAGE: page_text(ROOT, rows)}
    if a.write:
        for name, text in texts.items():
            with open(os.path.join(ROOT, name), "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        print("%d entries, %d with a time" % (len(rows), sum(row["worst_ns"] != "-" for row in rows)))
        return 0
    for name, text in texts.items():
        path = os.path.join(ROOT, name)
        with open(path, encoding="utf-8", newline="") as handle:
            if handle.read().replace("\r\n", "\n") != text:
                bad.append("%s is not what src/ gives: python tools/dev_env/wcet.py --write" % name)
    print("\n".join(bad) or "%d entries, and each loop has a ceiling" % len(rows))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
