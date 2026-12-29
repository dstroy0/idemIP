# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""How a length goes from a call to the loop that it bounds, for tools/dev_env/wcet.py.

A loop of the register can have `n` in its ceiling, with the text that is its value. Where that text is a parameter of the
function, or a member of one, the length comes from the call, and this file follows it there. It is then one of these:

  - a constant or a define, which takes the place of `n`
  - a line of the register with `size` for its head, which has a define or the text `parts n`
  - a parameter of the caller, so the next call gives it
  - in the stack, the length of a part of one message, and IDEMIP_MESSAGE_BYTES bounds it

A function of STREAMS takes text of any length. There, a length that is none of the first three has no ceiling, and that is an
error. The build that counts the turns tests each line and each IDEMIP_MESSAGE_BYTES of this file.
"""
import collections
import re

import wcet_code

MESSAGE = "IDEMIP_MESSAGE_BYTES"
STREAMS = ("src/crypto/", "src/aes_cmac.", "src/md5.", "src/sha1.", "src/sha256.", "src/shuffle.", "src/checksum.", "src/common.",
           "src/permute.", "src/scale.")
N = re.compile(r"\bn\b")

# The parameter that has a length: its place, the member of it, and what one of its units has in octets. A length from a first
# octet to a last one has two members, `len - first`.
Carried = collections.namedtuple("Carried", "place member scale")
# A length that an earlier call gave, and that the working set of a stream holds. Each caller has it too.
HELD = Carried(-1, "", "1")
# The length that a call gives: its text, and the place of the argument that has it. @c apart says that the text is not what is
# in that place: it is the difference of two members. @c pointer has the argument where the text is a member of what it points at.
Given = collections.namedtuple("Given", "text begin end pointer")


def is_stream(path):
    return path.startswith(STREAMS)


def split(text, begin, end):
    """The places of the parts between commas."""
    out, depth, last = [], 0, begin
    for i in range(begin, end):
        depth += (text[i] in "([{") - (text[i] in ")]}")
        if depth == 0 and text[i] == ",":
            out.append((last, i))
            last = i + 1
    return out + [(last, end)]


def parameters(function):
    """The names of the parameters of a function."""
    out = []
    for begin, end in split(function.shown, 0, len(function.shown)):
        one = function.shown[begin:end]
        name = re.search(r"\(\*(?:const\s+)?(\w+)\)", one) or re.search(r"(\w+)\s*(?:\[[^\]]*\])?\s*$", one)
        out.append(name.group(1) if name else "")
    return out


def grows(function, name):
    """Whether the body gives a parameter a new value that can be larger."""
    body = function.text[function.begin:function.end]
    return re.search(r"(?<![\w.>])%s\s*(?:\+\+|\+=|\*=|<<=|\|=|=(?!=))|\+\+\s*%s\b|&%s\b(?!-)" % (name, name, name), body) is not None


def carried(function, text):
    """The parameter that @p text is, or None. A product with a constant is that many octets for each unit."""
    found = re.fullmatch(r"(\w+)(?:->(\w+))?(?: \* ([A-Z][A-Z0-9_]*|\d+))?", wcet_code.simple(text))
    names = parameters(function)
    apart = re.fullmatch(r"(\w+)->(\w+) - \1->(\w+)", wcet_code.simple(text))
    if apart and apart.group(1) in names:
        return Carried(names.index(apart.group(1)), "%s - %s" % apart.group(2, 3), "1")
    if not found or found.group(1) not in names or (not found.group(2) and grows(function, found.group(1))):
        return None
    return Carried(names.index(found.group(1)), found.group(2) or "", found.group(3) or "1")


def members_of(text, begin, end, member):
    """The length that a list of members between two places gives. None: the list does not have the member."""
    places = [member_of(text, begin, end, one) for one in member.split(" - ")]
    if None in places:
        return None
    if len(places) == 1:
        return Given(wcet_code.one_line(text[places[0][0]:places[0][1]]), *places[0], "")
    return Given(" - ".join("(%s)" % wcet_code.one_line(text[one:last]) for one, last in places), *places[0], "")


def member_of(text, begin, end, member):
    """The place of the value of a member, in the list of a struct between two places."""
    for one, last in split(text, begin, end):
        found = re.compile(r"\s*\.%s\s*=\s*" % member).match(text, one, last)
        if found:
            return found.end(), last
    return None


def given(code, function, at, name, one):
    """The length that the call at @p at gives in the parameter @p one of the function @p name. None: it gives no such member."""
    text = function.text
    word = wcet_code.CALL.match(text, at)
    called = code.entries.get((word.group(1), word.group(2))) if word.group(2) else word.group(1)
    if (called or word.group(1)) != name and word.group(1) != name:
        raise ValueError("%s: a macro in %s hides a call of %s, which takes a length" % (function.path, function.name, name))
    ahead = re.search(r"EMBED_CALL(?:_V)?\(\s*$", text[max(0, at - 40):at])
    if ahead:
        begin = max(0, at - 40) + ahead.start()
        return members_of(text, at, wcet_code.closing(text, text.index("(", begin)), one.member)
    place = wcet_code.argument_place(text, at, one.place)
    if not place:
        raise ValueError("%s: %s calls %s with no argument for its length" % (function.path, function.name, name))
    begin, end = place
    whole = wcet_code.one_line(text[begin:end])
    if not one.member:
        return Given(whole, begin, end, "")
    literal = re.compile(r"\s*&\s*\(\s*(?:const\s+)?\w+\s*\)\s*\{").match(text, begin, end)
    if literal:
        return members_of(text, literal.end(), wcet_code.closing(text, literal.end() - 1, "{", "}"), one.member)
    held = whole[1:] + "." if re.fullmatch(r"&\w+", whole) else (whole if re.fullmatch(r"\w+", whole) else "(%s)" % whole) + "->"
    return Given(" - ".join(held + each for each in one.member.split(" - ")), begin, end, whole)


class Lengths:
    """The parameters of each function that bring in a length, and what each call gives in them."""

    def __init__(self, code, tops, constant):
        self.code, self.tops, self.constant = code, tops, constant
        self.known = {}
        self.missing = []  # (function, place of the call, called function, Given) with no ceiling at all
        for key in code.functions:
            self.of(key)

    def of(self, key):
        """The parameters of a function that bring in a length."""
        if key not in self.known:
            self.known[key] = set()  # a function that calls itself has its error elsewhere
            found = set()
            for one in self.code.functions[key]:
                for loop in self.code.loops[(one.path, one.begin)]:
                    top = self.tops.get((loop.path, loop.function, loop.head))
                    if top and N.search(top.ceiling):
                        found |= self.value(one, top)
                for at, other in self.code.calls(one):
                    found |= self.of(other) & {HELD}
                    for size, _ in self.sizes(one, at, other):
                        top = self.line(one, other, size)
                        if top and N.search(top.ceiling):
                            found |= self.value(one, top)
                        elif not top and not self.constant(size.text, one.path):
                            here = carried(one, size.text)
                            found |= {here} - {None}
                            if here is None:
                                self.missing.append((one, at, other[1], size))
            self.known[key] = found
        return self.known[key]

    @staticmethod
    def value(one, top):
        """Where the `n` of a ceiling comes from. In the stack, one that is no parameter is of a message, and it comes from nowhere."""
        here = carried(one, top.value)
        return {here} if here else {HELD} if is_stream(one.path) else set()

    def sizes(self, one, at, other):
        """(Given, Carried) for each length that a call gives."""
        out = []
        for each in sorted(self.of(other) - {HELD}):
            size = given(self.code, one, at, other[1], each)
            if size:
                out.append((size, each))
        return out

    def line(self, one, other, size):
        return self.tops.get((one.path, one.name, "size %s %s" % (other[1], size.text)))

    def closed(self, one, top):
        """A ceiling where no call brings in its `n`: the length is of one message."""
        return top.ceiling if not N.search(top.ceiling) or self.value(one, top) else N.sub(MESSAGE, top.ceiling)
