# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The loops, the functions and the calls of src/, for tools/dev_env/wcet.py.

A loop has its ceiling from its head where a counter starts at a constant, goes up by its step alone, and ends below a
constant. No statement of the body can change the counter. Each other loop has a line in the register, with the ceiling that
a person read out of the code. A comparison with a NONE value ends a list and does not bound it, so it gives no ceiling.
"""
import collections
import os
import re

COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])+'", re.S)
HEAD = re.compile(r"\b(for|while|do)\b")
DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)(\([^)]*\))?((?:[^\n]*\\\n)*[^\n]*)", re.M)
FUNCTION = re.compile(r"^(?!typedef|struct|enum|#|return|else|extern)((?:[A-Za-z_][\w \t\*]*?[ \t\*]))(\w+)\(([^;{}#]*)\)\s*\n\{", re.M)
NAME = re.compile(r"\b[A-Za-z_]\w*\b")
# A name, or a member of a name. A function that goes to a macro or into a choice by its name has no bracket behind it.
CALL = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*(?:\.\s*(\w+))?")
TABLE = re.compile(r"EMBED_TABLE_STORAGE\s+\w+Ns\s+(\w+)\s+EMBED_UNUSED\s*=\s*\{(.*?)\};", re.S)
MEMBER = re.compile(r"\.(\w+)\s*=\s*(idemip_\w+)")
CAST = re.compile(r"\(\s*(?:const\s+)?(?:embed_[ui](?:8|16|32|64)|embed_i?word|embed_index|unsigned|int)\s*\)")
# A word ends where no word character follows, so an expression has one way to split.
CONSTANT = re.compile(r"^(?:[ ()+\-*/<>]|(?:[A-Z][A-Z0-9_]*|\d+[uUlL]*|0x[0-9A-Fa-f]+[uUlL]*|\w+_t)(?!\w))+$")

Loop = collections.namedtuple("Loop", "path function head ordinal line begin body end ceiling")
Function = collections.namedtuple("Function", "path name shown begin end text")


def blank(match):
    return re.sub(r"[^\n]", " ", match.group(0))


def closing(text, at, left="(", right=")"):
    """The place of the bracket that closes the one at @p at."""
    depth = 0
    for i in range(at, len(text)):
        depth += (text[i] == left) - (text[i] == right)
        if depth == 0:
            return i
    raise ValueError("no end of a bracket")


def no_engine(text):
    """The code with no arm of an accelerator in it. The time of an accelerator is of its driver."""
    out, stack = [], []
    for line in text.split("\n"):
        word = re.match(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b\s*(.*?)\s*$", line)
        if word and word.group(1).startswith("if"):
            engine = re.match(r"^(!?)\s*\(?IDEMIP_\w+_ENGINE\)?$", word.group(2)) if word.group(1) == "if" else None
            stack.append(None if not engine else engine.group(1) == "!")
        elif word and word.group(1) == "endif":
            stack.pop()
        elif word and word.group(1) == "else" and stack[-1] is not None:
            stack[-1] = not stack[-1]
        out.append(" " * len(line) if False in stack and not word else line)
    return "\n".join(out)


def one_line(text):
    return " ".join(text.split())


def sources(root):
    """The code of each file of src/, with no comment and no string. Each line keeps its place."""
    out = {}
    for folder, _, names in os.walk(os.path.join(root, "src")):
        for name in sorted(names):
            if name.endswith((".c", ".h")):
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8", newline="") as handle:
                    text = handle.read().replace("\r\n", "\n")
                out[os.path.relpath(path, root).replace(os.sep, "/")] = no_engine(COMMENT.sub(blank, text))
    return out


def functions(path, text):
    """Each function of a file. The body starts at its { and ends behind its }."""
    out = []
    for match in FUNCTION.finditer(text):
        begin = match.end() - 1
        out.append(Function(path, match.group(2), one_line(match.group(3)), begin, closing(text, begin, "{", "}") + 1, text))
    return out


def is_constant(text):
    text = CAST.sub("", text).strip()
    return bool(text) and not re.search(r"_NONE\b|\bNULL\b", text) and bool(CONSTANT.match(text))


def simple(text):
    """An expression with no cast, and with no bracket around the whole of it."""
    text = CAST.sub("", text).strip()
    while text.startswith("(") and closing(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    return re.sub(r"\b(\d+)[uUlL]+\b", r"\1", text)


def head_ceiling(kind, head, body):
    """The ceiling that the head alone gives, or an empty text."""
    if kind != "for" or head.count(";") != 2:
        return ""
    first, test, step = [one.strip() for one in head.split(";")]
    start = re.match(r"^(?:\w+\s+)*?(\w+)\s*=\s*(.+)$", first)
    if not start or not is_constant(start.group(2)):
        return ""
    name = start.group(1)
    if not re.match(r"^(?:%s\+\+|\+\+%s|%s \+= \(?[A-Z0-9][A-Za-z0-9_]*\)?)$" % (name, name, name), step):
        return ""
    if re.search(r"(?:\+\+|--)\s*%s\b|&%s\b|\b%s\s*(?:\+\+|--|(?:[-+*/|&^]|<<|>>)?=(?!=))" % (name, name, name), body):
        return ""
    if "||" in test:
        return ""
    for part in test.split("&&"):
        limit = re.match(r"^\(*\s*%s\s*\)*\s*(<=|<)\s*(.+)$" % name, CAST.sub("", part).strip())
        if limit and is_constant(limit.group(2)):
            top = simple(limit.group(2))
            return top + " + 1" if limit.group(1) == "<=" else top
    return ""


def loops(function):
    """Each loop of a function, the outer one first."""
    out, seen, ends = [], collections.Counter(), set()
    text = function.text
    for match in HEAD.finditer(text, function.begin, function.end):
        kind = match.group(1)
        if match.start() in ends:
            continue  # the while of a do
        if kind == "do":
            body = text.index("{", match.end())
            last = closing(text, body, "{", "}") + 1
            tail = re.compile(r"\s*while\s*").match(text, last)
            ends.add(tail.start() + len(tail.group(0)) - len(tail.group(0).lstrip()))
            end = closing(text, tail.end())
            head, end = text[tail.end() + 1:end], text.index(";", end) + 1
        else:
            at = text.index("(", match.end() - 1)
            stop = closing(text, at)
            head = text[at + 1:stop]
            body = text.index("{", stop)
            if text[stop + 1:body].strip():
                raise ValueError("%s: a loop of %s has no { behind its head" % (function.path, function.name))
            end = closing(text, body, "{", "}") + 1
            last = end
        head = kind + " " + one_line(head)
        seen[head] += 1
        ceiling = head_ceiling(kind, head[len(kind) + 1:], text[body:last])
        out.append(Loop(function.path, function.name, head, seen[head], text.count("\n", 0, match.start()) + 1, match.start(),
                        body, end, ceiling))
    return out


def tables(files):
    """Unit.entry, for each entry of a namespace, to its function."""
    out = {}
    for text in files.values():
        for unit, body in TABLE.findall(text):
            out.update({(unit, entry): name for entry, name in MEMBER.findall(body)})
    return out


def macros(text):
    """The bodies of each macro of a file. A macro has one for each arm of an #if that defines it, and the text does not say which
    one a build takes."""
    out = {}
    for name, _, body in DEFINE.findall(text):
        if body.strip() and body not in out.setdefault(name, []):
            out[name].append(body)
    return {name: bodies for name, bodies in out.items() if bodies}


def parameters(text):
    """The parameters of each macro that has some."""
    return {name: re.findall(r"\w+", words) for name, words, _ in DEFINE.findall(text) if words}


def called(text, begin, end, known, entries, bodies, depth=0):
    """(place, function) for each function that the text between two places names, through the macros too.

    A name with no bracket is a call too: EMBED_CALL takes the function by its name, and a choice can be between two of them.
    """
    out = []
    for match in CALL.finditer(text, begin, end):
        name, member = match.groups()
        if member and (name, member) in entries:
            out.append((match.start(), entries[(name, member)]))
        elif name in known:
            out.append((match.start(), name))
        elif name in bodies and depth < 4:
            hidden = [one for body in bodies[name] for _, one in called(body, 0, len(body), known, entries, bodies, depth + 1)]
            out += [(match.start(), one) for one in dict.fromkeys(hidden)]
    return out


def argument_place(text, at, place):
    """Where the argument number @p place of the call at @p at begins and ends, or nothing where the call has none."""
    head = re.compile(r"[\w.\s]*\(").match(text, at)
    if not head:
        return None
    end, depth, parts, last = closing(text, head.end() - 1), 0, [], head.end()
    for i in range(head.end(), end):
        depth += (text[i] in "([{") - (text[i] in ")]}")
        if depth == 0 and text[i] == ",":
            parts.append((last, i))
            last = i + 1
    parts.append((last, end))
    return parts[place] if place < len(parts) else None


def argument(text, at, place):
    """The text of the argument number @p place of the call at @p at, or an empty text."""
    found = argument_place(text, at, place)
    return one_line(text[found[0]:found[1]]) if found else ""


def pointers(text, begin, end, passed):
    """The calls through a pointer: a member of a struct behind ->, or a parameter that is a function."""
    out = [(m.start(), m.group(1)) for m in re.finditer(r"->\s*(\w+)\s*\(", text[begin:end])]
    for name in passed:
        out += [(m.start(), name) for m in re.finditer(r"(?<![\w>.])%s\s*\(" % name, text[begin:end])]
    return sorted((at + begin, name) for at, name in out)


class Code:
    """What src/ has: the functions by their file and name, their loops, and the entries."""

    def __init__(self, root):
        import wcet_spans  # it reads this file too
        self.files = sources(root)
        self.model = wcet_spans.MODEL
        self.entries = {**tables(self.files), **wcet_spans.entries()}
        self.functions, self.loops, self.shared = collections.defaultdict(list), {}, {}
        self.seen = {}  # the names that each file can call
        self.known_calls = {}  # the calls of each function, by its file and its place
        header_macros = {}
        for path, text in self.files.items():
            if path.endswith(".h"):
                for name, bodies in macros(text).items():
                    header_macros[name] = list(dict.fromkeys(header_macros.get(name, []) + bodies))
        self.macros = {path: {**header_macros, **macros(text)} for path, text in self.files.items()}
        self.parameters = {}
        for text in self.files.values():
            self.parameters.update(parameters(text))
        for path, text in list(self.files.items()) + [(self.model, wcet_spans.model())]:
            self.macros.setdefault(path, {})
            for one in functions(path, text):
                self.functions[(path, one.name)].append(one)
                self.loops[(path, one.begin)] = loops(one)
                if path.endswith(".h") or one.name.startswith("idemip_") or path == self.model:
                    # Two files can have one function, for two builds. The first file is its home, and it has each of the bodies.
                    home = self.shared.setdefault(one.name, path)
                    if home != path:
                        self.functions[(home, one.name)].append(one)

    def place(self, path, name):
        """The key of a function that the code of @p path calls by @p name."""
        return (path, name) if (path, name) in self.functions else (self.shared[name], name)

    def calls(self, one):
        """(place, key) for each call of a function."""
        place = (one.path, one.begin)
        if place not in self.known_calls:
            self.known_calls[place] = self.read_calls(one)
        return self.known_calls[place]

    def read_calls(self, one):
        if one.path not in self.seen:
            self.seen[one.path] = {name for path, name in self.functions if path == one.path} | set(self.shared)
        known = self.seen[one.path]
        found = called(one.text, one.begin, one.end, known, self.entries, self.macros[one.path])
        return [(at, self.place(one.path, name)) for at, name in found if name in known]

    def pointers(self, one):
        passed = re.findall(r"\(\*(?:const\s+)?(\w+)\)", one.shown)
        return pointers(one.text, one.begin, one.end, passed)

    def all_loops(self):
        """The loops of the library. The ones of the model of MMgr have their ceilings in wcet_spans.py."""
        return [one for (path, _), part in self.loops.items() for one in part if path != self.model]
