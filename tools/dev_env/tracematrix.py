#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The bidirectional traceability matrix: each RFC clause to its code, its evidence and its coverage, and back.

CLAUSE. One normative keyword of one sentence of a document in docs/learn/RFC, such as RFC9293-3.1-MUST-2. In a document
of docs/learn/NIST also a numbered step, such as FIPS180-4-6.2.2-STEP-3, and a section with no step and no rule.
CODE. The function, macro or data object of src/ that a comment stands on or in. A type is no implementation.
EVIDENCE. A Unity case of test/, an operation of test/acvp that runs the vectors of NIST, or a theorem of theory/.
COVERAGE. A linked case, when it runs alone, enters a linked function, and the suites take each branch of it.

No person writes a link a second time. A comment links its item to a clause when it names the document and quotes words
of the sentence with the keyword in them, or gives the label of the clause, such as MUST-21. A step needs its number, as in
"FIPS 180-4 sec 6.2.2 steps 1 to 4", and "FIPS 203 sec 7.1 Algorithm 19 steps 1 to 3". tools/dev_env/rfc.py --audit proves that each quotation is in the document.

The gate fails in these conditions:
  - A clause in scope has no code or no evidence, and tracematrix.txt does not list it as open.
  - An entry of tracematrix.txt is out of date.
  - A case or a theorem goes back to no clause, and tracematrix.txt does not list it.
  - A comment names a section that its document does not have.
  - A reason of an exemption is in none of the parts [proof], [text] and [unproven], or in two of them. A reason is a claim
    in one direction or the other, such as "the library sends no UNSAFE option". [proof] has the case that fails when the
    claim is false, and its positive control, a case that puts the thing there and sees it found.
  - A claim that the library has no such thing has absent:PATTERN for its case, and its control is a name with the thing. The
    pattern must find the control, and no name in the code of src/. The thing under another name escapes it.
  - A linked function changed, and its evidence did not. --review accepts the function after a person read it.
  - With --cover, no linked case enters a linked function, or a branch of a linked function stays open. A feature can take
    the code of an older method out of the build, so --cover takes more than one build.

A link says that the code and the case name the clause. A reader decides if the evidence is sufficient.

    python tools/dev_env/tracematrix.py                     the totals of each document
    python tools/dev_env/tracematrix.py --check             the gate
    python tools/dev_env/tracematrix.py --open 9293         the open clauses of one document, with their text
    python tools/dev_env/tracematrix.py --write             write the lists of tracematrix.txt again. A function that
                                                            changed alone keeps its old hash, so the gate still fails
    python tools/dev_env/tracematrix.py --review src/a.c:f  accept one function that changed alone
    python tools/dev_env/tracematrix.py --check --cover DIR the gate, with the coverage build in DIR
    python tools/dev_env/tracematrix.py --prove             put each fault into the tree, and expect the gate to name it
    python tools/dev_env/tracematrix.py --csv matrix.csv    the matrix, one line for each clause
"""
import argparse
import collections
import csv
import os
import re
import sys

import rfc
import tracecode
import tracedoc
from tracedoc import clauses, section_names, sections  # noqa: F401

ROOT = os.getcwd()
CORPUS = os.path.join(ROOT, "docs", "learn")
REGISTER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tracematrix.txt")

# A shorter piece of text is in too many sentences to name one.
PIECE_MIN = 20

SECTION = r"sec(?:tion)?\.? (?:\d+|[A-Z])(?:\.\d+)*\b"
STEPS = r"(?: Algorithm \d+)?(?: steps? \d+[a-z]?\b(?:(?:, | and | to )\d+[a-z]?\b)*)?"
CITED = re.compile(r"\b" + rfc.DOCUMENT + r"(?:'s)?,? (" + SECTION + STEPS + r"(?:(?:,| and| or)+ " + SECTION + STEPS + r")*)")
ONE_SECTION = re.compile(r"sec(?:tion)?\.? ((?:\d+|[A-Z])(?:\.\d+)*)\b(" + STEPS + ")")
STEP_RANGE = re.compile(r"(\d+)([a-z]?)(?: to (\d+))?")
MEMBER = re.compile(r"@var (\w+)::(\w+)")

DECISIONS = ("caller", "not-applicable", "deviation")
REASONED = ("document", "section") + DECISIONS
LISTS = ("review", "unreached", "absent", "insensitive", "loose", "open")
CLAIMS = ("proof", "text", "unproven")  # the parts that each have reasons of the parts of REASONED
ABSENT = "absent:"  # ahead of the pattern of a thing that src/ does not have
NAME = re.compile(r"[A-Za-z_]\w*")
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)

# What one comment names. @c target is an item of the code, or the name of a case or a theorem.
# @c places has each (document, section, step), and the step is "" where the comment names none.
Link = collections.namedtuple("Link", "target evidence named around pieces labels places")


class Row:
    """One line of the matrix."""

    def __init__(self, clause):
        self.clause = clause
        self.code = []
        self.evidence = []

    def complete(self):
        return bool(self.code and self.evidence)


class Register:
    """The decisions and the lists of tracematrix.txt."""

    def __init__(self):
        self.head = []
        self.reasons = {name: {} for name in REASONED}
        self.digests = {}
        self.open = {}
        self.loose = []
        self.unreached = []
        self.absent = []
        self.insensitive = []
        self.review = {}
        self.proof = {}  # a reason to its case and its positive control
        self.text = []
        self.unproven = []


def read_register(text):
    out = Register()
    part = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            if part is None:
                out.head.append(line)
            continue
        if line.startswith("["):
            part = line.strip("[]")
            if part not in REASONED + LISTS + CLAIMS:
                raise SystemExit("tracematrix.txt has no part %s" % line)
            continue
        if part in ("text", "unproven"):
            getattr(out, part).append(line)
            continue
        words = line.split(None, 2 if part in DECISIONS + ("review", "proof") else 1)
        if part in ("loose", "unreached", "absent", "insensitive"):
            getattr(out, part).append(words[0])
        elif part == "open":
            out.open[words[0]] = words[1]
        elif part == "review":
            out.review[words[0]] = (words[1], words[2])
        elif part == "proof":
            if len(words) < 3:
                raise SystemExit("tracematrix.txt: [proof] %s has no reason" % line)
            out.proof[words[2]] = (words[0], words[1])
        else:
            if len(words) < (3 if part in DECISIONS else 2):
                raise SystemExit("tracematrix.txt: [%s] %s has no reason" % (part, line))
            out.reasons[part][words[0]] = words[-1]
            if part in DECISIONS:
                out.digests[words[0]] = words[1]
    while out.head and not out.head[-1]:
        out.head.pop()
    return out


def register_text(register):
    lines = list(register.head)
    for name in REASONED:
        if register.reasons[name]:
            lines += ["", "[%s]" % name]
            for ident, reason in register.reasons[name].items():
                lines.append(" ".join([ident] + ([register.digests[ident]] if name in DECISIONS else []) + [reason]))
    lines += ["", "[proof]"] + ["%s %s %s" % (pair + (reason,)) for reason, pair in register.proof.items()]
    lines += ["", "[text]"] + register.text
    lines += ["", "[unproven]"] + register.unproven
    lines += ["", "[review]"] + ["%s %s %s" % ((item,) + pair) for item, pair in register.review.items()]
    lines += ["", "[unreached]"] + register.unreached
    lines += ["", "[absent]"] + register.absent
    lines += ["", "[insensitive]"] + register.insensitive
    lines += ["", "[loose]"] + register.loose
    lines += ["", "[open]"] + ["%s %s" % pair for pair in register.open.items()]
    return "\n".join(lines).lstrip("\n") + "\n"


def cited_places(flat):
    """(place in the text, document, section, step) for each citation, with one entry for each step.

    The step is "STEP-3", or "ALG-19-STEP-3" for a line of an algorithm. It is "ALG-19" where the comment names no line, and
    "" where it names neither."""
    for m in CITED.finditer(flat):
        number = rfc.document(m.groups()[:3])
        for one in ONE_SECTION.finditer(m.group(4)):
            section = tracedoc.plain(one.group(1))
            algorithm = re.match(r" Algorithm (\d+)", one.group(2))
            within = "ALG-%s" % algorithm.group(1) if algorithm else ""
            named = [within] if within else []
            ranges = STEP_RANGE.findall(one.group(2)[algorithm.end() if algorithm else 0 :])
            if ranges:
                named = []
            for first, letter, last in ranges:
                lead = within + "-STEP-" if within else "STEP-"
                named += ["%s%d%s" % (lead, n, letter) for n in range(int(first), int(last or first) + 1)]
            for step in named or [""]:
                yield m.start(), number, section, step


def is_case(path, name):
    """Whether a function of test/ is evidence."""
    return name.startswith("test_") or (path == "test/acvp/acvp_run.c" and name.startswith("acvp_"))


def suite_of(path):
    return os.path.splitext(os.path.basename(path))[0]


class Tree:
    """The items of the code and the evidence, and what each comment names."""

    def __init__(self, files):
        self.units = {path: tracecode.Unit(text) for path, text in files if not path.endswith(".lean")}
        self.where = {}  # the name of a function to its item
        self.entries = {}
        self.words = collections.defaultdict(list)  # a word to each item whose code has it
        self.evidence = {}  # the name of a case or a theorem to a function that gives its hash
        for path, unit in self.units.items():
            if path.startswith("src/"):
                for name, kind in unit.kinds.items():
                    if kind == "function":
                        self.where.setdefault(name, "%s:%s" % (path, name))
            else:
                for name, kind in unit.kinds.items():
                    if kind == "function" and is_case(path, name):
                        self.evidence["%s.%s" % (suite_of(path), name)] = (path, name)
        self.names = {}  # each name in the code of src/, to the first file that has it
        for path, text in files:
            if path.replace(os.sep, "/").startswith("src/"):
                for name in NAME.findall(COMMENT.sub(" ", text)):
                    self.names.setdefault(name, path)
        self.links, self.cited = [], []
        for path, text in files:
            if path.startswith("src/"):
                self.entries.update(tracecode.entries(text))
        for path, text in files:
            if path.endswith(".lean"):
                self.read_proofs(path, text)
            else:
                self.read_comments(path, text)

    def functions(self):
        return set(self.where.values())

    def executes(self, items):
        """The functions of @p items, and for a macro or a data object each function that uses it."""
        if not self.words:
            # Another thread can read the words while this one fills them, so they go in place when they are whole.
            words = collections.defaultdict(list)
            for path, unit in self.units.items():
                if path.startswith("src/"):
                    for name, parts in unit.parts.items():
                        for word in set(tracecode.TOKEN.findall(" ".join(parts))) - {name}:
                            words[word].append((unit.kinds[name], path, name))
            self.words = words
        out = set()
        for item in items:
            path, _, name = item.rpartition(":")
            if self.units[path].kinds.get(name) == "function":
                out.add(item)
                continue
            seen, ahead = {name}, [name]
            while ahead:
                for kind, user, other in self.words.get(ahead.pop(), ()):
                    if kind == "function":
                        out.add("%s:%s" % (user, other))
                    elif other not in seen:
                        seen.add(other)
                        ahead.append(other)
        return out

    def read_proofs(self, path, text):
        for line, doc, name, whole in tracecode.theorems(text):
            ident = "lean:%s.%s" % (suite_of(path), name)
            self.evidence[ident] = whole
            flat = rfc.normalize(doc)
            self.cited += [("%s:%d" % (path, line),) + one[1:] for one in cited_places(flat)]
            self.add(flat, [], [], lambda at, ident=ident: ident, True)

    def read_comments(self, path, text):
        unit = self.units[path]
        recent, subject = [], []
        lines = text.split("\n")
        for order, (start, block) in enumerate(rfc.comment_blocks_of(text.splitlines())):
            flat = rfc.normalize(block)
            last = start + block.count("\n")
            self.cited += [("%s:%d" % (path, start),) + one[1:] for one in cited_places(flat)]
            for _, number in rfc.named(flat):
                if order < 3 and number not in subject:
                    subject.append(number)
                if number in recent:
                    recent.remove(number)
                recent.insert(0, number)
            del recent[6:]
            item = unit.at(start, last)
            # An empty line between a comment and an item says that the comment is not about the item.
            if item is not None and item.first > last and any(not line.strip() for line in lines[last : item.first - 1]):
                item = None
            self.add(flat, recent, subject, self.target(path, flat, item), not path.startswith("src/"))

    def target(self, path, flat, item):
        """The function that gives the item for a place in the comment."""
        members = [(m.end(), m.group(1), m.group(2)) for m in MEMBER.finditer(flat)]

        def find(at):
            if path.startswith("test/"):
                named = item is not None and item.kind == "function" and is_case(path, item.name)
                return "%s.%s" % (suite_of(path), item.name) if named else None
            above = [(kind, name) for end, kind, name in members if end <= at]
            if above:
                return self.where.get(self.entries.get(above[-1], ""))
            if item is None or not item.name:
                return None
            if item.kind == "prototype":
                return self.where.get(item.name)
            return "%s:%s" % (path, item.name)

        return find

    def add(self, flat, recent, subject, target, evidence):
        marks = rfc.named(flat)
        own = list(dict.fromkeys(n for _, n in marks))
        around = own + [n for n in list(recent) + subject if n not in own]
        by_target = collections.defaultdict(lambda: ([], [], []))
        if flat.count('"') % 2 == 0:
            for m in rfc.QUOTED.finditer(flat):
                near = [n for at, n in marks if at < m.start()][-1:]
                for part in re.split(r"\.\.\.+|\u2026", m.group(1)):
                    key, _ = rfc.squeeze(part)
                    if len(key) >= PIECE_MIN:
                        by_target[target(m.start())][0].append((key, near + [n for n in around if n not in near]))
        for m in tracedoc.LABEL.finditer(flat):
            by_target[target(m.start())][1].append("%s-%s" % m.groups())
        for at, number, section, step in cited_places(flat):
            by_target[target(at)][2].append((number, section, step))
        for name, (pieces, labels, places) in by_target.items():
            if name is not None:
                self.links.append(Link(name, evidence, own, around, pieces, labels, places))

    def evidence_hash(self, names):
        """The hash of the code of each case and theorem in @p names."""
        out = []
        for name in sorted(names):
            place = self.evidence[name]
            out.append(name + " " + (tracecode.digest([place]) if isinstance(place, str) else self.units[place[0]].hash(place[1])))
        return tracecode.digest(out) if out else "-"


class Matrix:
    """The clauses, the links, the hashes and the decisions."""

    def __init__(self, texts, files, register):
        self.register = register
        self.texts = texts
        self.old = tracedoc.replaced(texts)
        self.names = {}  # the sections of each document that a comment names
        self.tree = Tree(files)
        found = [c for number in sorted(texts, key=tracedoc.order_of) for c in clauses(number, texts[number])]
        self.rows = {c.ident: Row(c) for c in found}
        self.trace(found)
        self.by_item = collections.defaultdict(set)
        for row in self.rows.values():
            for item in row.code:
                self.by_item[item] |= set(row.evidence)

    def trace(self, found):
        of_document = collections.defaultdict(list)
        of_label = collections.defaultdict(list)
        for c in found:
            of_document[c.number].append(c)
            for label in c.labels:
                of_label[(c.number, label)].append(c)
        self.traced = set()
        for link in self.tree.links:
            reached = []
            for piece, candidates in link.pieces:
                for number in candidates:
                    hits = [c for c in of_document[number] if tracedoc.quotes(c, piece)]
                    reached += hits
                    # A later document can repeat the sentence, so each one that the comment itself names has the link.
                    if hits and number not in link.named:
                        break
            for label in link.labels:
                for number in link.around or ["9293"]:
                    if (number, label) in of_label:
                        reached += of_label[(number, label)]
                        break
            for number, section, step in link.places:
                row = self.rows.get("%s-%s-%s" % (number, section, step or "DEF-1"))
                if row:
                    reached.append(row.clause)
            for c in reached:
                side = self.rows[c.ident].evidence if link.evidence else self.rows[c.ident].code
                if link.target not in side:
                    side.append(link.target)
                if link.evidence:
                    self.traced.add(link.target)

    # -- the state ------------------------------------------------------------

    def out_of_scope(self, clause):
        """Why a clause is out of scope, or None."""
        reasons = self.register.reasons
        if clause.number in reasons["document"]:
            return reasons["document"][clause.number]
        if clause.number in self.old:
            return "RFC %s replaces this document" % self.old[clause.number]
        section = clause.section
        while section:
            reason = reasons["section"].get("%s-%s" % (tracedoc.prefix(clause.number), section))
            if reason:
                return reason
            section = section.rpartition(".")[0]
        return None

    def decision(self, row):
        """The state of one line of the matrix."""
        if self.out_of_scope(row.clause):
            return "out of scope"
        for name in DECISIONS:
            if row.clause.ident in self.register.reasons[name]:
                return name
        return "traced" if row.complete() else "open"

    def open(self):
        return {i: r.clause.digest for i, r in self.rows.items() if self.decision(r) == "open"}

    def loose(self):
        """The cases and the theorems that go back to no clause."""
        return sorted(set(self.tree.evidence) - self.traced)

    def hashes(self):
        """(hash of the code, hash of the evidence) of each linked item, and of each static helper of it.

        A helper has the evidence of the functions that call it."""
        whole = collections.defaultdict(set)
        for item, evidence in self.by_item.items():
            path, _, name = item.rpartition(":")
            whole[item] |= evidence
            for helper in self.tree.units[path].helpers(name):
                whole["%s:%s" % (path, helper)] |= evidence
        out = {}
        for item in sorted(whole):
            path, _, name = item.rpartition(":")
            out[item] = (self.tree.units[path].own_hash(name), self.tree.evidence_hash(whole[item]))
        return out

    # -- the gate -------------------------------------------------------------

    def problems(self):
        return self.link_problems() + self.drift_problems() + self.section_problems() + self.claim_problems()

    def claims(self):
        """Each reason of the register, one time, to the first entry that has it."""
        out = {}
        for part in REASONED:
            if part != "caller":
                for ident, reason in self.register.reasons[part].items():
                    out.setdefault(reason, ident)
        return out

    def absence_problems(self, pattern, control, reason):
        """@p pattern finds its control, and nothing in src/."""
        out = [] if pattern.search(control) else ["%s does not find %s, its positive control: %s" % (pattern.pattern, control, reason)]
        found = sorted(name for name in self.tree.names if pattern.search(name))
        return out + ["%s has %s, and the claim is false: %s" % (self.tree.names[name], name, reason) for name in found[:3]]

    def claim_problems(self):
        register, out = self.register, []
        now = self.claims()
        parts = [("proof", register.proof), ("text", register.text), ("unproven", register.unproven)]
        for reason, ident in now.items():
            have = [name for name, part in parts if reason in part]
            if not have:
                out.append("%s: no case shows this claim, and [proof] needs one with its positive control: %s" % (ident, reason))
            elif len(have) > 1:
                out.append("%s: the claim is in [%s] and in [%s]: %s" % (ident, have[0], have[1], reason))
        for name, part in parts:
            out += ["[%s] has a claim that no entry makes: %s" % (name, reason) for reason in part if reason not in now]
            out += ["[%s] has a claim two times: %s" % (name, reason) for reason in sorted(set(part)) if list(part).count(reason) > 1]
        for reason, (case, control) in register.proof.items():
            if case.startswith(ABSENT):
                out += self.absence_problems(re.compile(case[len(ABSENT) :], re.I), control, reason)
                continue
            out += ["%s is no case, and it is the proof of: %s" % (one, reason) for one in (case, control) if one not in self.tree.evidence]
            if case == control:
                out.append("%s is the proof and its own positive control: %s" % (case, reason))
        return out

    def link_problems(self):
        out = []
        register = self.register
        now = self.open()
        for ident in now:
            row = self.rows[ident]
            if ident not in register.open:
                absent = " and ".join(w for w, have in (("code", row.code), ("evidence", row.evidence)) if not have)
                out.append("%s has no link to %s: %s" % (ident, absent, row.clause.text))
        for ident, digest in list(register.open.items()) + list(register.digests.items()):
            if ident not in self.rows:
                out.append("%s is in tracematrix.txt and in no document" % ident)
            elif self.rows[ident].clause.digest != digest:
                out.append("%s has a different text now: %s" % (ident, self.rows[ident].clause.text))
            elif ident in register.open and ident not in now:
                out.append("%s is complete or decided, and its [open] entry must go" % ident)
        loose, listed = set(self.loose()), set(register.loose)
        out += ["%s goes back to no clause" % name for name in sorted(loose - listed)]
        out += ["%s goes back to a clause or is not there, and its [loose] entry must go" % name for name in sorted(listed - loose)]
        return out

    def drift_problems(self):
        out = []
        register = self.register
        now = self.hashes()
        for item, (code, evidence) in now.items():
            if item not in register.review:
                out.append("%s has a clause and no hash in [review]" % item)
                continue
            was = register.review[item]
            if was[0] != code and was[1] == evidence:
                out.append("%s changed, and its evidence did not. Change the evidence, or read the function and use --review" % item)
            elif was != (code, evidence):
                out.append("%s or its evidence changed, and [review] has the old hash" % item)
        out += ["%s has no clause or is not there, and its [review] entry must go" % item for item in register.review if item not in now]
        return out

    def has_step(self, ident):
        """Whether the document has the step, or the algorithm where @p ident names no line of it."""
        return ident in self.rows or ident + "-STEP-1" in self.rows

    def section_problems(self):
        out = []
        names = self.names
        for place, number, name, step in self.tree.cited:
            if number not in self.texts:
                if not number.isdigit():
                    out.append("%s: %s is not in docs/learn/NIST" % (place, number))
                continue
            if number not in names:
                names[number] = section_names(self.texts[number])
            if name not in names[number]:
                out.append("%s: %s has no sec %s" % (place, tracedoc.prefix(number), name))
            elif step and not number.isdigit() and not self.has_step("%s-%s-%s" % (number, name, step)):
                words = step.replace("ALG-", "Algorithm ").replace("-STEP-", " step ").replace("STEP-", "step ")
                out.append("%s: %s has no sec %s %s" % (place, number, name, words))
        return out

    def unreached(self, seen):
        """The traced clauses that no linked case reaches. @p seen is what tracecover.py measured."""
        out = []
        for ident, row in self.rows.items():
            if self.decision(row) != "traced":
                continue
            cases = [e for e in row.evidence if not e.startswith("lean:")]
            code = self.tree.executes(row.code)
            if cases and not any(code & set(seen["entered"].get(name, ())) for name in cases):
                out.append(ident)
        return out

    def absent(self, seen):
        """The linked functions that no coverage build has."""
        functions = self.tree.functions()
        traced = {item for row in self.rows.values() if self.decision(row) == "traced" for item in row.code}
        return sorted((traced & functions) - set(seen["functions"]))

    def coverage_problems(self, seen):
        now = self.unreached(seen)
        listed = self.register.unreached
        out = ["%s: no linked case enters %s" % (i, " or ".join(self.rows[i].code)) for i in now if i not in listed]
        out += ["%s is reached or not traced, and its [unreached] entry must go" % i for i in listed if i not in now]
        absent = self.absent(seen)
        out += ["%s is not in the coverage build, and not in [absent]" % i for i in absent if i not in self.register.absent]
        out += ["%s is in the coverage build or not linked, and its [absent] entry must go" % i for i in self.register.absent if i not in absent]
        for item, (taken, total) in sorted(seen["functions"].items()):
            if taken < total:
                out.append("%s has %d of %d branches" % (item, taken, total))
        return out

    # -- the proof ------------------------------------------------------------

    def prove(self):
        """(count of the faults, each fault that the gate does not name). The faults are in memory, on the tree itself."""
        count, blind = 0, []
        for item in self.hashes():
            count += 1
            path, _, name = item.rpartition(":")
            unit = self.tree.units[path]
            kept = unit.parts[name]
            before = unit.own_hash(name)
            for changed in ([kept[0] + " 1"], [tracecode.changed_name(kept[0])] + kept[1:]):
                unit.parts[name] = changed
                if unit.own_hash(name) == before:
                    blind.append("%s changed, and its hash did not" % item)
            unit.parts[name] = kept
        for ident, row in self.rows.items():
            if self.decision(row) != "traced":
                continue
            for side in ("code", "evidence"):
                count += 1
                kept = getattr(row, side)
                setattr(row, side, [])
                if not any(line.startswith(ident + " has no link to " + side) for line in self.link_problems()):
                    blind.append("%s lost its %s, and the gate did not name it" % (ident, side))
                setattr(row, side, kept)
        for name in sorted(self.traced):
            count += 1
            self.traced.discard(name)
            if not any(line.startswith(name + " goes back to no clause") for line in self.link_problems()):
                blind.append("%s lost its clause, and the gate did not name it" % name)
            self.traced.add(name)
        for number in self.texts:
            count += 1
            self.tree.cited.append(("a fault", number, "9999", ""))
            if not any(line.startswith("a fault: ") for line in self.section_problems()):
                blind.append("%s has no sec 9999, and the gate did not name it" % number)
            self.tree.cited.pop()
        more = self.prove_claims()
        count, blind = count + more[0], blind + more[1]
        if not self.by_item or not self.traced:
            raise SystemExit("the tree has no link, so there is nothing to prove")
        return count, blind

    def prove_claims(self):
        """The same for the claims: each one loses its proof and its control, and src/ gets the thing that it does not have."""
        count, blind = 0, []
        whole = self.register.proof
        for reason, pair in whole.items():
            # The gate reads one claim here, so a fault of it does not wait for the names of each other one.
            count += 2
            self.register.proof = {}
            if not any(line.endswith(reason) and " no case shows " in line for line in self.claim_problems()):
                blind.append("a claim lost its proof, and the gate did not name it: %s" % reason)
            lost = "a_suite.a_case_that_is_not_there"
            self.register.proof = {reason: (pair[0], lost)}
            if not any(lost in line and line.endswith(reason) for line in self.claim_problems()):
                blind.append("a claim lost its positive control, and the gate did not name it: %s" % reason)
            if pair[0].startswith(ABSENT):
                count += 1
                self.register.proof = {reason: pair}
                self.tree.names[pair[1]] = "a fault"
                if not any(line.startswith("a fault has ") and line.endswith(reason) for line in self.claim_problems()):
                    blind.append("src/ got the thing, and the gate did not name the claim: %s" % reason)
                del self.tree.names[pair[1]]
        self.register.proof = whole
        return count, blind

    # -- the register ---------------------------------------------------------

    def record(self):
        """Write each list again. An item that changed alone keeps its old hash, and so does one with a new name."""
        register = self.register
        now = self.hashes()
        gone = {evidence for item, (_, evidence) in register.review.items() if item not in now and evidence != "-"}
        kept = {}
        for item, (code, evidence) in now.items():
            was = register.review.get(item)
            if was is None:
                if evidence not in gone:
                    kept[item] = (code, evidence)
            elif was[0] != code and was[1] == evidence:
                kept[item] = was
            else:
                kept[item] = (code, evidence)
        register.review = kept
        # A claim with no proof goes out of its list by hand or here, and no command puts one in.
        now = self.claims()
        register.unproven = [reason for reason in register.unproven if reason in now and reason not in register.proof and reason not in register.text]
        register.open = self.open()
        register.loose = self.loose()

    def review(self, *items):
        now = self.hashes()
        for item in items:
            if item not in now:
                raise SystemExit("%s has no clause, or is not there" % item)
            self.register.review[item] = now[item]


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


def read_corpus():
    out = {}
    for name in os.listdir(os.path.join(CORPUS, "RFC")):
        m = re.match(r"^rfc0*(\d+)\.txt$", name)
        if m:
            out[m.group(1)] = rfc.read(os.path.join(CORPUS, "RFC", name))
    for name in os.listdir(os.path.join(CORPUS, "NIST")):
        if name.endswith(".txt"):
            key = name[:-4]
            out[key.upper()] = rfc.read(os.path.join(CORPUS, "NIST", name))
    return out


def read_tree():
    out = []
    for root in ("src", "test", "theory"):
        for base, below, names in os.walk(os.path.join(ROOT, root)):
            below[:] = sorted(d for d in below if d not in {"__pycache__", "vendor", "mmgr", ".lake"})
            for name in sorted(names):
                if name.endswith((".c", ".h", ".lean")) and name != "unity_runner.c":
                    path = os.path.join(base, name)
                    out.append((os.path.relpath(path, ROOT).replace(os.sep, "/"), rfc.read(path)))
    return out


def write_csv(matrix, path, seen):
    with open(path, "w", encoding="utf-8", newline="") as out:
        table = csv.writer(out)
        table.writerow(["clause", "level", "labels", "state", "code", "evidence", "entered by", "branches", "reason", "text"])
        for ident, row in matrix.rows.items():
            state = matrix.decision(row)
            reason = matrix.out_of_scope(row.clause) or matrix.register.reasons.get(state, {}).get(ident, "")
            code = matrix.tree.executes(row.code) if seen else set()
            entered = [e for e in row.evidence if code & set(seen["entered"].get(e, ()))] if seen else []
            branches = ["%s %d/%d" % ((i,) + tuple(seen["functions"][i])) for i in row.code if i in seen["functions"]] if seen else []
            c = row.clause
            table.writerow([ident, c.level, " ".join(c.labels), state, " ".join(row.code), " ".join(row.evidence), " ".join(entered), " ".join(branches), reason, c.text])


def totals(matrix):
    count = collections.defaultdict(collections.Counter)
    for row in matrix.rows.values():
        count[row.clause.number][matrix.decision(row)] += 1
    states = ("traced",) + DECISIONS + ("open", "out of scope")
    print("%-10s" % "document" + "".join("%16s" % s for s in states))
    whole = collections.Counter()
    for number in sorted(count, key=tracedoc.order_of):
        whole.update(count[number])
        if set(count[number]) != {"out of scope"}:
            print("%-10s" % number + "".join("%16d" % count[number][s] for s in states))
    print("%-10s" % "all" + "".join("%16d" % whole[s] for s in states))
    print("%d cases and theorems, %d go back to no clause" % (len(matrix.tree.evidence), len(matrix.loose())))
    print("%d linked functions, macros and data objects" % len(matrix.by_item))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="exit nonzero when the register and the tree differ")
    ap.add_argument("--write", action="store_true", help="write the lists of the register again")
    ap.add_argument("--review", metavar="ITEM", action="append", default=[], help="accept a function that changed alone")
    ap.add_argument("--open", metavar="DOCUMENT", help="the open clauses of one document")
    ap.add_argument("--prove", action="store_true", help="put each fault into the tree, and expect the gate to name it")
    ap.add_argument("--csv", metavar="FILE", help="write the matrix")
    ap.add_argument("--cover", metavar="DIR", action="append", help="a coverage build, whose cases then run one at a time")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    register = read_register(rfc.read(REGISTER)) if os.path.exists(REGISTER) else Register()
    matrix = Matrix(read_corpus(), read_tree(), register)
    seen = None
    if args.cover:
        import tracecover

        seen = tracecover.measure(matrix, args.cover)
    if args.csv:
        write_csv(matrix, args.csv, seen)
    if args.review:
        matrix.review(*args.review)
    if args.write:
        matrix.record()
        if seen:
            register.unreached = matrix.unreached(seen)
            register.absent = matrix.absent(seen)
    if args.write or args.review:
        with open(REGISTER, "w", encoding="utf-8", newline="\n") as out:
            out.write(register_text(register))
        return 0
    if args.prove:
        count, blind = matrix.prove()
        for line in blind:
            print(line)
        print("%d faults, %d that the gate does not name" % (count, len(blind)))
        return 1 if blind else 0
    if args.open:
        for ident in matrix.open():
            row = matrix.rows[ident]
            if row.clause.number == args.open:
                have = "code " + row.code[0] if row.code else "evidence " + row.evidence[0] if row.evidence else "no link"
                print("%s %s [%s]\n    %s" % (ident, " ".join(row.clause.labels), have, row.clause.text))
        return 0
    totals(matrix)
    if args.check:
        problems = matrix.problems() + (matrix.coverage_problems(seen) if seen else [])
        for line in problems:
            print(line)
        print("%d differences between tracematrix.txt and the tree" % len(problems))
        return 1 if problems else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
