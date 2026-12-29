#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
import functools
import operator
import os
import re
import struct
import sys

import wcet_arms
import wcet_code
import wcet_length
import wcet_spans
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
    "object": "the size of a type or of an object, which `tools/dev_env/wcet_sizes.tsv` has from a compiler",
    "chance": "none. The standard draws again until a number is good, and the ceiling has a small chance to be passed",
}
COLUMNS = ("entry", "function", "file", "classes", "ceilings", "path", "formula", "turns", "chunk", "chunk_turns", "outside",
           "chunk_ns", "jitter_ns", "worst_ns", "case")
MEASURED = 4  # the last columns are of a machine
SIZES = {"embed_word": 4, "embed_bool": 1}
N = wcet_length.N
COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.Gt: operator.gt, ast.LtE: operator.le,
           ast.GtE: operator.ge}
BINARY = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.floordiv, ast.Mod: operator.mod,
          ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.BitAnd: operator.and_, ast.BitOr: operator.or_}
FLOOR = 1000  # nanoseconds. A shorter call has more of the clock in it than of the entry
TERMS = 6  # the terms of a formula in the TSV. --entry has them all
OCTETS = 1500  # `n` for the value of a formula with no end: one Ethernet payload
CHUNKS = 16  # the bound of a stream is the worst of so many whole chunks in a row

LINE = re.compile(r"^(\w+) \| (.+) \| (%s) \| ([^|]+?)(?: \| ([^|]+))?$" % "|".join(KINDS))
Said = collections.namedtuple("Said", "kind ceiling value mode why text")


def said(kind, text, why):
    ceiling, _, value = [one.strip() for one in text.partition(" : ")]
    mode = re.match(r"^(?:(all|once|parts|stream) )?(.*)$", ceiling)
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


def constant_size(values, size, path):
    """The size without its casts, where it is a constant of the file, or an empty text."""
    size = wcet_code.simple(size)
    # The octets of an array of the file that has a constant number of them.
    held = re.fullmatch(r"EMBED_SIZEOF\((\w+)\)", size)
    if held:
        found = set(re.findall(r"\bembed_u8\s+%s\[([^\]]+)\]" % held.group(1), values.code.files[path]))
        size = found.pop() if len(found) == 1 else size
    try:
        return size if wcet_code.is_constant(size) and values.of(size, path) >= 0 else ""
    except (KeyError, SyntaxError, ValueError):
        return ""


def ceilings(code, root, unknown=None):
    """The ceiling of each loop and of each length that a call gives, and what is wrong with the register. @p unknown takes the
    place of a size that the table of the sizes does not have, for the build that measures it."""
    lines, bad = register(root)
    out, used = {}, set()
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
    out.update({key: line for key, line in lines.items() if key[2].startswith(("size ", "stream", "share", "most ", "octets "))})
    out.update({key: said("caller" if N.search(line[0]) else "define", "%s : %s" % line, "") for key, line in wcet_spans.lines().items()})
    follow = lengths(code, out)
    sizes, fresh = wcet_spans.sizes(root), set()
    for bodies in code.functions.values():
        for one in bodies:
            used |= {(one.path, one.name, "stream"), (one.path, one.name, "share")}
            used |= {key for key in lines if key[:2] == (one.path, one.name) and key[2].startswith("most ") and
                     key[2][5:] in names_below(code, (one.path, one.name))}
            used |= {(one.path, one.name, "octets " + other[1]) for _, other in code.calls(one)}
            for at, other in code.calls(one):
                used |= {(one.path, one.name, "size %s %s" % (other[1], size.text)) for size, _ in follow.sizes(one, at, other)}
    for one, at, other, size in follow.missing:
        key = (one.path, one.name, "size %s %s" % (other, size.text))
        if wcet_spans.is_object(size.text):
            fresh.add(key)
            if key not in sizes and not unknown:
                bad.append("%s:%d %s: %s has no size of %s: harness.py wcet turns --write" % (
                    one.path, one.text.count("\n", 0, at) + 1, one.name, wcet_spans.SIZES, size.text))
            out[key] = said(wcet_spans.KIND, sizes.get(key, unknown or "0"), "")
            continue
        if wcet_length.is_stream(one.path):
            bad.append("%s:%d %s: the length that %s gets has no ceiling: %s" % (
                one.path, one.text.count("\n", 0, at) + 1, one.name, other, size.text))
        out[key] = said("packet", wcet_length.MESSAGE, "")
    bad += ["%s: %s has no such loop: %s" % key for key in lines if key not in used or key[:2] not in code.functions]
    # The build that measures the sizes writes the table again, so a row that no call uses is no fault there.
    bad += ["%s: %s %s has a size in %s, and no call gives it" % (key + (wcet_spans.SIZES,)) for key in sizes if key not in fresh and not unknown]
    for path, function, head in lines:
        if head == "share" and bool(N.search(out[(path, function, head)].ceiling)) != ("@" in out[(path, function, head)].value):
            bad.append("%s: %s shares a quotient of `n` with no length, or a length with no `n`" % (path, function))
        if head == "share" and re.search(r" [+-] ", re.sub(r"\([^()]*\)", "", out[(path, function, head)].ceiling)):
            bad.append("%s: %s shares a sum, and each term of a bound has factors alone" % (path, function))
        if head == "share" and not sharing(code, out, path, function):
            bad.append("%s: %s reaches no loop with the ceiling that it shares" % (path, function))
    return out, list(dict.fromkeys(bad))


def octet_places(code, tops, called):
    """The lengths of a message below a function: (path, function, head) of each line with the octets of a whole one."""
    names = {key for key in below(code, called)}
    return sorted(key for key, top in tops.items() if key[:2] in names and key[2].startswith("size ") and
                  re.search(r"\bn\b|\b%s\b" % wcet_length.MESSAGE, top.ceiling) and top.kind != wcet_spans.KIND)


def below(code, key):
    """The functions that a function reaches, with itself."""
    out, ahead = set(), [key]
    while ahead:
        one = ahead.pop()
        if one not in out:
            out.add(one)
            ahead += [other for body in code.functions.get(one, ()) for _, other in code.calls(body)]
    return out


def names_below(code, key):
    return {name for _, name in below(code, key) - {key}}


def sharing(code, tops, path, function):
    """The loops that the function reaches and whose ceiling has the quotient of its line with `share`."""
    part, names = tops[(path, function, "share")].ceiling, below(code, (path, function))
    return [loop for loop in code.all_loops() if (loop.path, loop.function) in names - {(path, function)} and
            (loop.path, loop.function, loop.head) in tops and part in tops[(loop.path, loop.function, loop.head)].ceiling]


def lengths(code, tops):
    values = Values(code)
    return wcet_length.Lengths(code, tops, lambda size, path: constant_size(values, size, path))


# --- the value of an expression -------------------------------------------------------------------


def choice(text):
    """The form of Python for each `a ? b : c` of a text, the ones in brackets too."""
    out, at, marks = "", 0, []
    while at < len(text):
        if text[at] == "(":
            end = wcet_code.closing(text, at)
            out += "(" + choice(text[at + 1:end]) + ")"
            at = end + 1
            continue
        if text[at] in "?:":
            marks.append((text[at], len(out)))
        out += text[at]
        at += 1
    if not marks:
        return out
    first = marks[0][1]
    # The `:` of the first `?` is the one behind as many pairs as there are between them.
    depth = 0
    for mark, place in marks:
        depth += 1 if mark == "?" else -1
        if depth == 0:
            return "((%s) if (%s) else (%s))" % (choice(out[first + 1:place]), out[:first], choice(out[place + 1:]))
    raise ValueError("a choice with no end: " + text)


class Values:
    """What the defines of src/ are at the default sizes, for a machine word of 32 bits."""

    def __init__(self, code):
        self.code = code
        self.known, self.whole = {}, {}

    def text(self, name, path):
        """The body of a macro. A term whose length came from a call has the names of the two files, with a `|` between the paths.
        Where a macro has a body for each arm of an #if, the one with the largest value counts, because each build has a bound."""
        found = [tuple(self.code.macros[one][name]) for one in path.split("|") if name in self.code.macros[one]]
        if len(set(found)) > 1:
            raise ValueError("%s: %s has more than one value there" % (path, name))
        if not found:
            return None
        if len(found[0]) == 1 or name in self.code.parameters:
            return found[0][-1]
        return max(found[0], key=lambda body: self.of(body, path))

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
        """An expression of C as one of Python."""
        text = re.sub(r"\b(0x[0-9A-Fa-f]+|\d+)[uUlL]+\b", r"\1", wcet_code.CAST.sub("", text.replace("\\\n", " ")))
        return " ".join(choice(text).split()).replace("&&", " and ").replace("||", " or ")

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
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
            return ~self.number(node.operand, path) & 0xFFFFFFFF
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


@functools.lru_cache(None)
def long_name(name):
    return re.search(r"\bn\b|\b%s\b" % wcet_length.MESSAGE, name) is not None


@functools.lru_cache(None)
def free_name(name):
    return N.search(name) is not None


class Costs:
    """The turns of each function with all that it calls, one time for each function."""

    def __init__(self, code, tops):
        self.code, self.tops, self.values = code, tops, Values(code)
        self.follow = lengths(code, tops)
        self.done, self.busy, self.reached, self.irregular = {}, [], {}, []
        self.worth = {}  # the value of each name of a product

    def of(self, key, free=frozenset()):
        """The cost of a function. The functions in @p free cost nothing here, because a function above has them apart."""
        free = frozenset(name for name in free if name in self.reach(key))
        place = (key, free)
        if place not in self.done:
            if key in self.busy:
                raise ValueError("a function calls itself: " + " > ".join(name for _, name in self.busy + [key]))
            self.busy.append(key)
            # A function with an arm for each build has more than one body, and the dearest one counts.
            self.done[place] = max((self.body(one, free) for one in self.code.functions[key]), key=lambda one: one.turns)
            self.busy.pop()
        return self.done[place]

    def reach(self, key):
        """The names of the functions that a function reaches."""
        if key not in self.reached:
            self.reached[key] = set()  # a function that calls itself has its error in of()
            for one in self.code.functions[key]:
                for _, other in self.code.calls(one):
                    self.reached[key] |= {other[1]} | self.reach(other)
        return self.reached[key]

    def amount(self, formula):
        """The value of a sum of products, with its `n` at OCTETS."""
        out, worth = 0, self.worth
        for names, times in formula.items():
            for name in names:
                if name not in worth:
                    worth[name] = self.values.of(shown(name[0]), name[1])
                times *= worth[name]
            out += times
        return out

    def with_length(self, cost, size, path):
        """A cost with the text @p size of a file in the place of `n`."""
        text = re.sub(r"EMBED_SIZEOF\s*\(\s*(\w+)\s*\)", r"sizeof_\1", size)
        formula = {}
        for names, times in cost.terms.items():
            product_of = {(): times}
            for name, home in names:
                if free_name(name):
                    home = "|".join(dict.fromkeys(home.split("|") + path.split("|")))
                    name = N.sub("(%s)" % text if re.search(r"\W", text) else text, name)
                product_of = product(product_of, {((name, home),): 1})
            formula = plus(formula, product_of)
        seen = collections.OrderedDict(((kind if text == new else "define" if not N.search(new) else kind, new), None)
                                       for kind, text, new in ((kind, text, N.sub(size, text)) for kind, text in cost.ceilings))
        return cost._replace(turns=self.amount(formula), terms=formula, ceilings=seen)

    def sized(self, one, at, key, free=frozenset()):
        """(the cost of a call, whether its lengths are parts of one text). The lengths that the call gives take the place of `n`."""
        cost, given = self.of(key, free), []
        free = frozenset(name for name in free if name in self.reach(key))
        if not any(free_name(name) for names in cost.terms for name, _ in names):
            return cost, False
        parts = False
        for size, carried in self.follow.sizes(one, at, key):
            top = self.follow.line(one, key, size)
            if top:
                parts = parts or top.mode == "parts"
                given.append(self.follow.closed(one, top))
            else:
                text = constant_size(self.values, size.text, one.path) or "n"
                given.append(text if carried.scale == "1" else "(%s) * %s" % (text, carried.scale))
        if wcet_length.HELD in self.follow.of(key):
            given.append("n")
        if not given:
            given = ["0"]  # the call names no member, and it is then 0
        size = max(given, key=lambda text: self.values.of(text, one.path))
        if key[0] == self.code.model and not self.is_long([(size, "")]):
            # A span of a constant size is a number of turns, so a formula has no name for each of the hundreds of them.
            turns = self.with_length(cost, str(self.values.of(size, one.path)), one.path).turns
            return Cost(turns, {(): turns} if turns else {}, cost.path, collections.OrderedDict(), cost.outside), parts
        place = (key, size, one.path, free)
        if place not in self.done:
            self.done[place] = cost if size == "n" else self.with_length(cost, size, one.path)
        return self.done[place], parts

    @staticmethod
    def is_long(names):
        return any(long_name(name) for name, _ in names)

    @staticmethod
    def has(names, ceiling):
        """Whether a product has the quotient @p ceiling for one of its factors, or the one of a whole message for its `n`."""
        return any(name in (ceiling, N.sub(wcet_length.MESSAGE, ceiling)) for name, _ in names)

    def stream(self, cost, chunk, path):
        """(the turns of a stream with no octet, the turns of one chunk). The turns of n octets are not more than the first and the
        second one for each chunk that the octets need, up to CHUNKS of them. A cost with a square of `n` has no such form."""
        if any(sum(1 for name, _ in names if N.search(name)) > 1 for names in cost.terms):
            return None
        size = self.values.of(chunk, path)

        def at(octets):
            return self.with_length(cost, str(octets), path).turns

        each = max(at((i + 1) * size) - at(i * size) for i in range(CHUNKS))
        return max(at(i * size) - (i * each) for i in range(CHUNKS + 1)), each

    def body(self, one, free):
        loops = self.code.loops[(one.path, one.begin)]
        paid = {}  # what the turns of the loops around a call multiply. A loop of arms makes its calls one time
        seen, costs, outside, best = collections.OrderedDict(), [], set(), (0, None)
        for loop in loops:
            top = self.tops[(loop.path, loop.function, loop.head)]
            ceiling = self.follow.closed(one, top)
            sums = terms(ceiling, one.path)
            around = [other for other in loops if other.begin < loop.begin and loop.end <= other.end]
            before = {(): 1}
            if around and top.mode != "all":
                before = paid[max(around, key=lambda other: other.begin).begin]
                sums = product(sums, before)
            paid[loop.begin] = before if top.mode == "once" else sums
            costs.append((loop.begin, sums))
            seen[(top.kind, top.text.replace(top.ceiling, ceiling))] = None
        for _ in self.code.pointers(one):
            outside.add(one.name)
        # The calls that a function has a limit for go apart: the rest has them for nothing, and their limit pays for them.
        apart = {name: self.tops[(one.path, one.name, "most " + name)] for name in self.reach((one.path, one.name)) - free
                 if (one.path, one.name, "most " + name) in self.tops}
        inside = free | set(apart)
        shared = self.tops.get((one.path, one.name, "share"))
        for at, key in self.code.calls(one):
            if key[1] in inside:
                continue
            cost, parts = self.sized(one, at, key, inside)
            parts = parts or (one.path, one.name, "octets " + key[1]) in self.tops
            around = [loop for loop in loops if loop.begin <= at < loop.end]
            sums = paid[max(around, key=lambda loop: loop.begin).begin] if around else {(): 1}
            pays = product(sums, cost.terms)
            if shared:
                # The turns of the loops with this ceiling are of the whole call, so the loops around the call do not multiply them.
                whole = {names: times for names, times in cost.terms.items() if self.has(names, shared.ceiling)}
                pays = plus(product(sums, {names: times for names, times in cost.terms.items() if names not in whole}), whole)
            if parts:
                # The parts of a text have the octets of the text together, so a turn pays for what needs no octet alone.
                bare = {names: times for names, times in cost.terms.items() if not self.is_long(names)}
                pays = plus(product(sums, bare), {names: times for names, times in cost.terms.items() if names not in bare})
            costs.append((at, pays))
            seen.update(cost.ceilings)
            outside |= cost.outside
            all_of = self.amount(pays)
            best = max(best, (all_of, key), key=lambda each: each[0])
        formula = {}
        for _, cost in costs:
            formula = plus(formula, cost)
        try:
            # A term with a minus stays in the plain sum alone, so the plain sum can be the lower one of the two bounds.
            formula = min(formula, wcet_arms.Sum(one.text, costs).of(one.begin + 1, one.end - 1), key=self.amount)
        except wcet_arms.Irregular:
            self.irregular.append(one)
        for name, top in sorted(apart.items()):
            key = next(other for other in self.code.functions if other[1] == name and name in self.reach((one.path, one.name)))
            cost = self.of(key, free)
            if any(N.search(each) for names in cost.terms for each, _ in names):
                raise ValueError("%s: %s has a limit for %s, whose cost has a length" % (one.path, one.name, name))
            pays = product(terms(top.ceiling, one.path), cost.terms)
            formula = plus(formula, pays)
            seen.update(cost.ceilings)
            seen[(top.kind, top.text)] = None
            outside |= cost.outside
            best = max(best, (self.amount(pays), key), key=lambda each: each[0])
        own = sum(self.amount(cost) for at, cost in costs if any(at == loop.begin for loop in loops))
        way = (one.name,) + (self.of(best[1], free).path if best[1] and best[0] > own else ())
        return Cost(self.amount(formula), formula, way, seen, outside)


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


def rows_of(root, most=TERMS, ceilings=None):
    """The rows of the TSV with no time, and what is wrong. A formula has @p most terms, and 0 is all of them."""
    code = wcet_code.Code(root)
    tops, bad = (ceilings, []) if ceilings else globals()["ceilings"](code, root)
    if bad:
        return [], bad
    costs = Costs(code, tops)
    out = []
    for (unit, entry), function in sorted(code.entries.items(), key=lambda one: (code.shared[one[1]], one[0])):
        if code.shared[function] == code.model:
            continue
        cost, path = costs.of(code.place("", function)), code.shared[function]
        chunk, fixed, each = "-", cost.turns, "-"
        if any(free_name(name) for names in cost.terms for name, _ in names):
            if wcet_length.is_stream(path):
                top = tops.get((path, function, "stream"))
                form = costs.stream(cost, top.ceiling, path) if top else None
                if not form:
                    bad.append("%s: %s takes a text of any length, and %s" % (path, function, "its turns have a square of it" if top else
                                                                              "it has no line with `stream`"))
                    continue
                chunk, fixed, each = top.ceiling, form[0], str(form[1])
            else:
                cost = costs.with_length(cost, wcet_length.MESSAGE, path)
                fixed = cost.turns
        elif (path, function, "stream") in tops:
            bad.append("%s: %s has a line with `stream`, and no length" % (path, function))
        out.append({
            "entry": "%s.%s" % (unit, entry), "function": function, "file": code.shared[function],
            "classes": " ".join(one for one in KINDS if any(kind == one for kind, _ in cost.ceilings)) or "none",
            "ceilings": "; ".join(sorted({text for _, text in cost.ceilings if not wcet_spans.is_span(text)})) or "no loop",
            "path": " > ".join(cost.path), "formula": formula_text(costs, cost, TERMS), "turns": str(fixed),
            "chunk": chunk, "chunk_turns": each,
            "outside": " ".join(sorted(cost.outside)) or "-", "chunk_ns": "-", "jitter_ns": "-", "worst_ns": "-", "case": "-",
            "short": formula_text(costs, cost, 3)})
    return ([], bad) if bad else (out, [])


def read_tsv(root):
    path = os.path.join(root, TSV)
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as handle:
        lines = [line.rstrip("\n").split("\t") for line in handle if not line.startswith("#")]
    # The names of the columns are of the file, so a file with other columns keeps its times.
    return {line[0]: dict(zip(lines[0], line)) for line in lines[1:]}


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


def chunks_of(folder, rows, root):
    """The time of a chunk and its jitter for each function that test/wcet/chunks.c measured. Its chunk must be the one of the row."""
    path, out = os.path.join(folder, "chunks.txt"), {}
    if not os.path.isfile(path):
        return out
    values = Values(wcet_code.Code(root))
    sizes = {row["function"]: values.of(row["chunk"], row["file"]) for row in rows if row["chunk"] != "-"}
    with open(path, encoding="utf-8") as handle:
        for name, octets, each, jitter in (line.split() for line in handle):
            if sizes.get(name) != int(octets):
                raise ValueError("test/wcet/chunks.c gives %s chunks of %s octets, and the register has %s" % (name, octets, sizes.get(name)))
            out[name] = (int(each), int(jitter))
    return out


def tsv_text(rows, machine):
    head = ["# Written by tools/dev_env/wcet.py. docs/wcet.md has the meaning of each column.",
            "# The last four columns are of one machine: " + machine]
    return "\n".join(head + ["\t".join(COLUMNS)] + ["\t".join(row[one] for one in COLUMNS) for row in rows]) + "\n"


def streams(rows):
    """The table of the chunks: the turns and the time of one, for each stream that has a time."""
    out = ["| Stream | Octets of a chunk | Turns with no octet | Turns of a chunk | `t_operation`, ns | `t_jitter`, ns |",
           "| --- | --- | ---: | ---: | ---: | ---: |"]
    for row in rows:
        if row["chunk_ns"] != "-":
            out.append("| `%s` | `%s` | %s | %s | %s | %s |" % (row["entry"], row["chunk"], "{:,}".format(int(row["turns"])),
                                                              "{:,}".format(int(row["chunk_turns"])), row["chunk_ns"], row["jitter_ns"]))
    return "\n".join(out) + "\n"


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
            turns = "{:,}".format(int(row["turns"]))
            if row["chunk"] != "-":
                turns += " + {:,} for each `{}`".format(int(row["chunk_turns"]), row["chunk"])
            cells = (row["entry"], row["path"], row["ceilings"], row["classes"], turns, row["short"],
                     row["worst_ns"])
            out.append("| `%s` | `%s` | %s | %s | %s | `%s` | %s |" % (
                cells[0], cells[1], "`%s`" % cells[2].replace("; ", "`, `").replace("|", "\\|") if cells[2] != "no loop" else cells[2],
                cells[3].replace(" ", ", "), cells[4], cells[5].replace("|", "\\|"), cells[6]))
    return "\n".join(out).strip("\n") + "\n"


def page_text(root, rows):
    with open(os.path.join(root, PAGE), encoding="utf-8", newline="") as handle:
        text = handle.read().replace("\r\n", "\n")
    for name, made in (("entries", tables(rows)), ("chunks", streams(rows))):
        begin, end = "<!-- begin: %s -->\n" % name, "<!-- end: %s -->" % name
        if text.count(begin) != 1 or text.count(end) != 1:
            raise SystemExit("%s: the marks of the generated part are not there" % PAGE)
        text = text[: text.index(begin) + len(begin)] + "\n" + made + "\n" + text[text.index(end):]
    return text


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


def slower(rows, old, chunks, factor):
    """The time of a chunk of another run, with its jitter, against the TSV."""
    bad = []
    for row in rows:
        have = old.get(row["entry"], {})
        if row["function"] not in chunks:
            if have.get("chunk_ns", "-") != "-":
                bad.append("%s has the time of a chunk in %s, and no program measures it" % (row["entry"], TSV))
            continue
        if have.get("chunk_ns", "-") == "-":
            bad.append("%s has no time of a chunk in %s" % (row["entry"], TSV))
        elif sum(chunks[row["function"]]) > factor * max(int(have["chunk_ns"]) + int(have["jitter_ns"]), FLOOR):
            bad.append("%s took %d ns for a chunk, and %s has %s" % (row["entry"], sum(chunks[row["function"]]), TSV, have["chunk_ns"]))
    print("\n".join(bad + ["%d streams compared, %d out of their time" % (len(chunks), len(bad))]))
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
        chunks = chunks_of(a.against, rows, ROOT)
        return against(rows, old, times_of(a.against), a.factor) or slower(rows, old, chunks, a.factor)
    if a.times:
        found = times_of(a.times)
        with open(os.path.join(a.times, "machine.txt"), encoding="utf-8") as handle:
            machine = handle.read().strip()
        chunks = chunks_of(a.times, rows, ROOT)
        for row in rows:
            if row["function"] in found:
                row["worst_ns"], row["case"] = str(found[row["function"]][0]), found[row["function"]][1]
            if row["function"] in chunks:
                row["chunk_ns"], row["jitter_ns"] = [str(one) for one in chunks[row["function"]]]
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
