# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The sum of the costs of a function along its structure, for tools/dev_env/wcet.py.

A call takes one arm of an if. So the cost of the arms is the larger one, term by term: for each term, the larger of the two
numbers in front of it. That sum of products is not below any of the arms, at each value of the defines. An arm that ends with a
return, a break or a continue has nothing behind it, so its other arm is the rest of the block.

The arms of an #if count together, because a text does not say which one a build takes. A function whose text has another form
than the one of this library raises Irregular, and the plain sum is its bound.
"""
import collections
import re

import wcet_code

WORD = re.compile(r"(?:if|for|while|do|switch|return|break|continue|goto|else)\b|case\b|default\s*:")
ENDS = ("return", "break", "continue", "goto")
DIRECTIVE = re.compile(r"[ \t]*#(?:[^\n]*\\\n)*[^\n]*")

# A statement: its kind, its place, the places of its heads and blocks, and whether a build can leave it out.
Statement = collections.namedtuple("Statement", "kind begin end parts optional")


class Irregular(Exception):
    """The text has a form that this file does not read."""


def larger(one, other):
    """For each term, the larger of the two numbers in front of it."""
    out = {names: max(one.get(names, 0), other.get(names, 0)) for names in set(one) | set(other)}
    return {names: times for names, times in out.items() if times}


def plus(one, other):
    out = dict(one)
    for names, times in other.items():
        out[names] = out.get(names, 0) + times
    return {names: times for names, times in out.items() if times}


def after_space(text, at, end, depth=None):
    """The place of the next code. @p depth, where it is given, is a list that counts the open #if in its first element."""
    while at < end:
        if text[at].isspace():
            at += 1
            continue
        line = DIRECTIVE.match(text, at)
        if not line or text[at] != "#":
            return at
        if depth is not None:
            word = re.match(r"#\s*(\w+)", line.group(0).strip()).group(1)
            depth[0] += word.startswith("if") - (word == "endif")
        at = line.end()
    return end


def bracket(text, at):
    if at >= len(text) or text[at] != "(":
        raise Irregular("no ( at %d" % at)
    return wcet_code.closing(text, at) + 1


def block(text, at, end):
    """The place of the block that starts at the next code."""
    at = after_space(text, at, end)
    if at >= end or text[at] != "{":
        raise Irregular("no { at %d" % at)
    return at + 1, wcet_code.closing(text, at, "{", "}")


def plain_end(text, at, end):
    """The place behind the ; that ends a statement."""
    depth = 0
    while at < end:
        if text[at] == "#" and text[text.rfind("\n", 0, at) + 1:at].strip() == "":
            at = DIRECTIVE.match(text, at).end()
            continue
        depth += (text[at] in "([{") - (text[at] in ")]}")
        if depth == 0 and text[at] == ";":
            return at + 1
        at += 1
    raise Irregular("a statement with no end")


def statements(text, begin, end):
    """The statements of a block."""
    out, depth, at = [], [0], begin
    while True:
        at = after_space(text, at, end, depth)
        if at >= end:
            return out
        first, optional = at, depth[0] > 0
        word = WORD.match(text, at)
        kind = word.group(0).split(":")[0].strip() if word else ""
        if kind == "if":
            parts = []
            while True:
                head = text.index("(", at)
                stop = bracket(text, head)
                inside = block(text, stop, end)
                parts.append(((head, stop), inside))
                at = inside[1] + 1
                ahead = after_space(text, at, end)
                if not re.compile(r"else\b").match(text, ahead):
                    break
                ahead = after_space(text, ahead + 4, end)
                if re.compile(r"if\b").match(text, ahead):
                    at = ahead
                    continue
                inside = block(text, ahead, end)
                parts.append((None, inside))
                at = inside[1] + 1
                break
            out.append(Statement("if", first, at, parts, optional))
        elif kind in ("for", "while", "switch"):
            head = text.index("(", at)
            stop = bracket(text, head)
            inside = block(text, stop, end)
            at = inside[1] + 1
            out.append(Statement("switch" if kind == "switch" else "loop", first, at, [((first, stop), inside)], optional))
        elif kind == "do":
            inside = block(text, at + 2, end)
            at = plain_end(text, inside[1] + 1, end)
            out.append(Statement("loop", first, at, [((first, inside[0]), inside), ((inside[1], at), None)], optional))
        elif kind == "else":
            raise Irregular("an else with no if at %d" % at)
        elif kind in ("case", "default"):
            at = text.index(":", at) + 1
            out.append(Statement("label", first, at, [], optional))
        elif text[at] == "{":
            inside = block(text, at, end)
            at = inside[1] + 1
            out.append(Statement("block", first, at, [(None, inside)], optional))
        else:
            at = plain_end(text, at, end)
            out.append(Statement(kind if kind in ENDS else "plain", first, at, [], optional))


def leaves(some):
    """Whether nothing of the block around these statements comes behind them, in each build."""
    return bool(some) and some[-1].kind in ENDS and not some[-1].optional


class Sum:
    """The cost of a function from the costs at the places of its text."""

    def __init__(self, text, costs):
        self.text, self.costs, self.seen = text, sorted(costs, key=lambda one: one[0]), set()

    def at(self, begin, end):
        out = {}
        for number, (place, cost) in enumerate(self.costs):
            if begin <= place < end:
                self.seen.add(number)
                out = plus(out, cost)
        return out

    def of(self, begin, end):
        """The cost of the block between two places."""
        out = self.sequence(statements(self.text, begin, end))
        if len(self.seen) != len(self.costs):
            raise Irregular("a cost that is in no statement")
        return out

    def sequence(self, some):
        rest = {}
        for one in reversed(some):
            if one.kind == "if":
                rest = self.arms(one.parts, rest)
            elif one.kind == "switch":
                (head, inside), = one.parts
                rest = plus(plus(self.at(*head), self.labels(statements(self.text, *inside))), rest)
            elif one.kind in ("loop", "block"):
                for head, inside in one.parts:
                    rest = plus(rest, self.at(*head) if head else {})
                    rest = plus(rest, self.sequence(statements(self.text, *inside)) if inside else {})
            else:
                rest = plus(rest, self.at(one.begin, one.end))
        return rest

    def arms(self, parts, rest):
        if not parts:
            return rest
        head, inside = parts[0]
        some = statements(self.text, *inside)
        here = self.sequence(some)
        here = here if leaves(some) else plus(here, rest)
        if head is None:
            return here
        return plus(self.at(*head), larger(here, self.arms(parts[1:], rest)))

    def labels(self, some):
        """The largest group of a switch. A group goes on into the next label where nothing ends it."""
        groups = [[]]
        for one in some:
            if one.kind == "label" and (leaves(groups[-1]) or not groups[-1]):
                groups.append([])
            if one.kind != "label":
                groups[-1].append(one)
        out = {}
        for group in groups:
            out = larger(out, self.sequence(group))
        return out
