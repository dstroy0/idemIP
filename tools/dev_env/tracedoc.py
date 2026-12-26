# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The normative clauses of an RFC or of a NIST document, each with an identifier that does not depend on the code.

A clause is one normative keyword of one sentence: MUST, SHALL, REQUIRED, SHOULD or RECOMMENDED. RFC9293-3.1-MUST-2 is
the second MUST of section 3.1 of RFC 9293. A document that has no keyword in capitals states its rules with "must" and
"shall", and those are its keywords.

A NIST document writes "shall", "must" and "should", and states an algorithm with no keyword. So its clauses are each
keyword, each numbered step such as FIPS180-4-6.2.2-STEP-3, each step of an algorithm that has a number of its own, such
as FIPS203-7.1-ALG-19-STEP-1, and each section with no step and no rule, such as FIPS197-5.1.1-DEF-1. tracematrix.py uses
this.
"""
import collections
import hashlib
import re

import rfc

KEYWORD = re.compile(r"\b(MUST|SHALL|REQUIRED|SHOULD|RECOMMENDED)\b(?!- ?\d)")
CAPITAL = re.compile(r"\b(?:MUST|SHALL|REQUIRED|SHOULD|RECOMMENDED|MAY|OPTIONAL)\b(?!- ?\d)")
SMALL = re.compile(r"\b(must|shall)\b")
NIST = re.compile(r"\b(must|shall|should)\b")
STEP = re.compile(r"^ *(?:Step )?(\d+)\. +(?=\S)", re.M)
# FIPS 203, FIPS 204 and FIPS 205 give a number to each algorithm and to each line of it.
ALGORITHM = re.compile(r"^Algorithm (\d+)\b", re.M)
LINE = re.compile(r"^ *(\d+):[ \t]*", re.M)
# How much of a section stands for it in the matrix. The digest is of the complete section.
SHOWN = 240
# The text form of RFC 9293 can break a line behind the hyphen of a label.
LABEL = re.compile(r"\b(MUST|SHLD|REC)- ?(\d+)\b")
# The paragraph of BCP 14 that explains the keywords is no rule of the protocol.
BOILERPLATE = re.compile(r"key ?words? .{0,3}(?:MUST|REQUIRED)|\"MUST\"|'MUST'", re.I)

HEADING = re.compile(r"^( {0,14})(?:Appendix )?(\d+(?:\.\d+)*|[A-Z](?:\.\d+)*)(?:[.:](?!\d)| (?= |[A-Z]|- ))\s*(\S.*)$")
# A title in lower case is a heading where the contents have it.
LOWER = re.compile(r"^( {0,14})(\d+(?:\.\d+)+) ([a-z]\S* .*)$")
# A formula has a sign in it, and a sentence ends with a point.
FORMULA = re.compile(r"^\(|[=<>\[]|[.,;:]$")
CONTENTS = re.compile(r"^\s*(?:Table of )?Contents\s*$", re.I)
# A sentence can start with the word A, so the letter of an appendix needs its mark.
APPENDIX = re.compile(r"^\s*(?:Appendix [A-Z]\b|[A-Z](?:\.\d+)+[.:])")
DOTS = re.compile(r"(?:\s*\.){4,}\s*\d+\s*$")
LEADER = re.compile(r"(?:\s*\.){2,}\s*\d*\s*$|\s{2,}\d+\s*$")
SENTENCE = re.compile(r"(?<=[.;])\s+(?=[A-Z(\"*])")


def title_key(title):
    return rfc.squeeze(LEADER.sub("", title))[0][:12]


def plain(number):
    """The number of a section with no zero at its end, since RFC 2113 writes section 2 as 2.0."""
    return number[:-2] if number.endswith(".0") else number


def parts_of(number):
    return [int(p) if p.isdigit() else p for p in number.split(".")]


def follows(old, new):
    """Whether section @p new can come directly after section @p old."""
    if not old:
        return new in ([0], [1], [1, 1])
    # RFC 1071 has a section 4.2 and no section 4.1.
    if new[:-1] == old and new[-1] in (0, 1, 2):
        return True
    for depth, part in enumerate(old):
        if isinstance(part, int):
            if new == old[:depth] + [part + 1]:
                return True
        elif new == [chr(ord(part) + 1)]:
            return True
    return new == ["A"] and isinstance(old[0], int)


def contents(lines):
    """The entries of the contents, (number, start of the title), and the line of the first heading after them."""
    start = 0
    known = {}
    first = next((i for i, line in enumerate(lines) if CONTENTS.match(line)), None)
    if first is None:
        # Three entries with their page numbers, one after the other, are contents with no title.
        entry = [bool(HEADING.match(line) and DOTS.search(line)) for line in lines]
        first = next((i - 1 for i in range(len(lines) - 2) if all(entry[i : i + 3])), None)
    if first is not None:
        for i in range(first + 1, len(lines)):
            m = (LOWER.match(lines[i]) if DOTS.search(lines[i]) else None) or HEADING.match(lines[i])
            if not m:
                continue
            # The first line that repeats an entry of the contents is the first heading.
            if known.get(m.group(2)) == title_key(m.group(3)):
                start = i
                break
            known.setdefault(m.group(2), title_key(m.group(3)))
        if start == 0:
            known = {}
    return known, start


def sections(text):
    """(number, body) for each section, with the front matter in section 0. The contents tell which lines are headings."""
    lines = text.split("\n")
    known, start = contents(lines)
    levels = {n.count(".") for n in known if n[0].isdigit()}
    deepest = max((n.count(".") for n in known), default=-1)
    out, number, current, body = [], "0", [], []
    for i in range(start, len(lines)):
        line = lines[i]
        m = LOWER.match(line)
        if not m or known.get(m.group(2)) != title_key(m.group(3)):
            m = HEADING.match(line)
        if m and not LEADER.search(line):
            name = plain(m.group(2))
            new = parts_of(name)
            title = title_key(m.group(3))
            if any(n == name for n, _ in out) or name == number or not title:
                same = False
            elif m.group(2) in known:
                entry = known[m.group(2)][:8]
                same = title.startswith(entry) or entry.startswith(title)
            else:
                chapter = m.group(2).isdigit() and 0 in levels
                deep = not chapter and m.group(2).count(".") > deepest or not chapter and not (known.keys() - set("0123456789")) & set(m.group(2)[0])
                # The item of a list has its text on the next line, and a heading has an empty line there.
                # A title at the left margin can continue on a second line.
                above = i == 0 or not lines[i - 1].strip()
                alone = i + 1 == len(lines) or not lines[i + 1].strip() or (above and not m.group(1))
                marked = m.group(2)[0].isdigit() or APPENDIX.match(line)
                # Contents can leave out each entry of one level. The text of such a section can start on the next line.
                left_out = marked and levels and m.group(2).count(".") not in levels
                left_out = left_out and m.group(2).count(".") < deepest and not FORMULA.search(m.group(3).strip())
                same = ((deep and alone and marked) or left_out) and follows(current, new)
            if same:
                out.append((number, "\n".join(body)))
                number, current, body = name, new, []
                continue
        body.append(line)
    out.append((number, "\n".join(body)))
    return out


def labels_in(text):
    """Each label of a text, one time, in its order."""
    return list(dict.fromkeys("%s-%s" % pair for pair in LABEL.findall(text)))


def section_names(text):
    """The numbers that a comment can name: the headings, the contents, and the rules that RFC 6298 numbers as (2.1)."""
    entries, _ = contents(text.split("\n"))
    rules = re.findall(r"^\s*\((\d+\.\d+)\)\s", text, re.M)
    return {number for number, _ in sections(text)} | {plain(n) for n in entries} | set(rules)


Clause = collections.namedtuple("Clause", "ident number section level labels digest text key at end alone")


def prefix(number):
    """The name of a document in the identifier of a clause."""
    return "RFC" + number if number.isdigit() else number


def order_of(number):
    """The order of the documents: the RFCs by number, and then the others by name."""
    return (0, int(number), "") if number.isdigit() else (1, 0, number)


def steps(body):
    """(name, words) of each numbered step. The steps of a second list in the section have the letter b, and so on."""
    found = list(STEP.finditer(body))
    out, wanted, lists = [], 1, 0
    kept = []
    for m in found:
        value = int(m.group(1))
        if value == 1:
            lists += 1
            wanted = 1
        if value == wanted and lists:
            kept.append((m, "%d%s" % (value, "" if lists == 1 else chr(ord("a") + lists - 1))))
            wanted += 1
    for order, (m, name) in enumerate(kept):
        last = kept[order + 1][0].start() if order + 1 < len(kept) else len(body)
        out.append((name, rfc.flatten(body[m.end() : last])))
    return out


def algorithms(body):
    """(number of the algorithm, name, words) of each line of each algorithm. An empty line keeps its number.

    The name of an algorithm can also start a line of a sentence, so the algorithm is the last one that the text names
    before the line 1."""
    heads = list(ALGORITHM.finditer(body))
    kept, wanted, algorithm = [], 0, None
    for m in LINE.finditer(body):
        value = int(m.group(1))
        above = [head.group(1) for head in heads if head.start() < m.start()]
        if value == 1 and above:
            wanted, algorithm = 1, above[-1]
        if value == wanted:
            kept.append((m, algorithm))
            wanted += 1
    out = []
    for order, (m, algorithm) in enumerate(kept):
        more = order + 1 < len(kept) and kept[order + 1][1] == algorithm
        last = kept[order + 1][0].start() if more else (body + "\n").index("\n", m.end())
        out.append((algorithm, m.group(1), rfc.flatten(body[m.end() : last])))
    return out


def parts_of_nist(number, text):
    """The steps, and the sections that have no step and no rule, as (section, level, order, words)."""
    found = sections(text)
    names = [section for section, _ in found]
    for section, body in found:
        if section == "0":
            continue
        listed = steps(body)
        lines = algorithms(body)
        for algorithm, name, words in lines:
            yield section, "ALG-%s-STEP" % algorithm, name, words
        if len(listed) > 1:
            for name, words in listed:
                yield section, "STEP", name, words
        elif not lines and not any(other.startswith(section + ".") for other in names):
            words = rfc.flatten(body)
            if words and not re.search(r"\b(?:shall|must)\b", words):
                yield section, "DEF", "1", words


def clauses(number, text):
    """Each clause of one document, in its order. @c at and @c end are the place of the keyword in @c key."""
    out = keyword_clauses(number, text)
    if number.isdigit():
        return out
    for section, level, order, words in parts_of_nist(number, text):
        key, _ = rfc.squeeze(words)
        digest = hashlib.sha256(key.encode()).hexdigest()[:8]
        name = "%s-%s-%s-%s" % (number, section, level, order)
        out.append(Clause(name, number, section, level, (), digest, words[:SHOWN], key, 0, len(key), False))
    place = {section: order for order, (section, _) in enumerate(sections(text))}
    return sorted(out, key=lambda c: place[c.section])


def keyword_clauses(number, text):
    """The clauses that a keyword makes."""
    keyword = NIST if not number.isdigit() else KEYWORD if CAPITAL.search(text) else SMALL
    out = []
    count = collections.Counter()
    for section, body in sections(text):
        for sentence in SENTENCE.split(rfc.flatten(body)):
            words = list(keyword.finditer(sentence))
            if not words or BOILERPLATE.search(sentence):
                continue
            key, place = rfc.squeeze(sentence)
            digest = hashlib.sha256(key.encode()).hexdigest()[:8]
            for order, word in enumerate(words):
                if keyword is NIST:
                    level = word.group(1).upper()
                else:
                    level = "SHOULD" if word.group(1) in ("SHOULD", "RECOMMENDED") else "MUST"
                count[(section, level)] += 1
                # The label of a keyword is behind it, and before the next keyword.
                first = 0 if order == 0 else word.start()
                last = words[order + 1].start() if order + 1 < len(words) else len(sentence)
                at = sum(1 for p in place if p < word.start())
                out.append(
                    Clause(
                        "%s-%s-%s-%d" % (prefix(number), section, level, count[(section, level)]),
                        number,
                        section,
                        level,
                        tuple(labels_in(sentence[first:last])),
                        digest if len(words) == 1 else "%s.%d" % (digest, order + 1),
                        sentence,
                        key,
                        at,
                        at + len(word.group(1)),
                        len(words) == 1,
                    )
                )
    return out


def quotes(clause, piece):
    """Whether @p piece, in the form of rfc.squeeze, quotes the clause: it has the keyword of the clause in it.

    A line of an algorithm can be as short as "end if", so only its number names it."""
    if clause.level.startswith("ALG-"):
        return False
    if clause.key in piece:
        return True
    at = clause.key.find(piece)
    return at >= 0 and (clause.alone or (at <= clause.at and clause.end <= at + len(piece)))


def replaced(texts):
    """The documents that a later document in @p texts obsoletes, each with the later one."""
    out = {}
    for number, text in texts.items():
        m = re.search(r"^ *Obsoletes:((?:.*\n)(?: {8,}[\d, ]+.*\n)*)", text[:4000], re.M)
        if m:
            for old in re.findall(r"\b\d{3,5}\b(?!\s*$)|\b\d{3,5}\b", re.sub(r"[A-Z][a-z]+ (?:\d+, )?\d{4}\s*$", "", m.group(1), flags=re.M)):
                if old in texts and number.isdigit() and int(old) < int(number):
                    out[old] = number
    return out
