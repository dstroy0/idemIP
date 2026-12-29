#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Put a counter into each loop of src/, so that the programs of test/ prove the ceilings of docs/wcet.md.

  wcet_count.py plant            write the counters into src/ of this tree, which must be a copy
  wcet_count.py read <folder>... compare what the programs counted with the ceilings. A loop is entered where one folder has it

Each loop counts its turns from its start, and it has the value of its ceiling from that moment. A loop with `all` in its
ceiling counts over one call of its function. The program writes the most turns of each loop at its end, into the folder that
IDEMIP_WCET_TURNS names. A loop that goes over its ceiling fails, and so does one that no program enters.
"""
import collections
import glob
import os
import re
import sys

import wcet
import wcet_code
import wcet_length

HOOK = "test/wcet/wcet_turns.h"
INCLUDE = '#include "%s"\n' % HOOK


def bounds(code, ceilings, rows):
    """(path, function) to the bound of each entry as an expression of C, from the rows of the table. An entry whose length an
    earlier call gave has no such expression."""
    follow, out = wcet.lengths(code, ceilings), {}
    for row in rows:
        key = (row["file"], row["function"])
        carried, bodies = follow.of(key), code.functions[key]
        if wcet_length.HELD in carried:
            continue
        # A driver of a suite can call the library itself, and its turns are then in the call around it. So an entry that calls the
        # driver by itself has no test here, and neither has one whose length is an operand that it reads later.
        if any(code.pointers(one) for one in bodies) or any(
                wcet.N.search(top.ceiling) and not wcet_length.carried(one, top.value) for one in bodies
                for (path, function, _), top in ceilings.items() if (path, function) == (one.path, one.name) and top.value):
            continue
        given = []
        for one in sorted(carried):
            name = wcet_length.parameters(code.functions[key][0])[one.place]
            each = "(%s)" % " - ".join("%s->%s" % (name, member) for member in one.member.split(" - ")) if one.member else name
            given.append("(embed_u64)%s * (%s)" % ("(%s ? %s : 0u)" % (name, each) if one.member else each, one.scale))
        octets = "0u"
        for text in given:
            octets = "(%s > %s ? %s : %s)" % (text, octets, text, octets) if octets != "0u" else "(%s)" % text
        if row["chunk"] != "-":
            out[key] = "wcet_stream(%sULL, %sULL, %s, %s)" % (row["turns"], row["chunk_turns"], row["chunk"], octets)
        elif given:
            # The bound of the stack is for a message of so many octets.
            out[key] = "%s <= %s ? %sULL : (~0ULL >> 1)" % (octets, wcet_length.MESSAGE, row["turns"])
        else:
            out[key] = row["turns"] + "ULL"
    return out


def planted(code, ceilings, entries):
    """The new text of each file, and the loops in the order of their numbers."""
    order, out = [], {}
    follow = wcet.lengths(code, ceilings)
    sizes = collections.defaultdict(list)
    # A function that two files have is in the list of each of them, so each file takes its own ones.
    own = [one for (path, _), bodies in code.functions.items() for one in bodies if one.path == path]
    for one in own:
        for at, other in code.calls(one):
            for size, carried in follow.sizes(one, at, other):
                line = follow.line(one, other, size)
                if line:
                    sizes[one.path].append((one, at, other[1], size, carried.scale, line))
    # A call that shares the turns of the loops below it: its number, and what each turn of such a loop adds to it.
    shares, shared = {}, collections.defaultdict(str)
    for (path, function, head), said in sorted(ceilings.items()):
        if head == "share":
            number = len(order)
            one = code.functions[(path, function)][0]
            order.append(wcet_code.Loop(path, function, head, 1, one.text.count("\n", 0, one.begin) + 1, 0, 0, 0, said.ceiling))
            shares[(path, function)] = number
            for loop in wcet.sharing(code, ceilings, path, function):
                top = ceilings[(loop.path, loop.function, loop.head)].ceiling
                shared[(loop.path, loop.function, loop.head)] += "wcet_shared(%du, (embed_u64)(%s) * (embed_u64)(%s)); " % (number, said.value, top)
    # A function that another one reaches so many times at most.
    limits, limited = collections.defaultdict(str), collections.defaultdict(str)
    for (path, function, head), said in sorted(ceilings.items()):
        if head.startswith("most "):
            number = len(order)
            one = code.functions[(path, function)][0]
            order.append(wcet_code.Loop(path, function, head, 1, one.text.count("\n", 0, one.begin) + 1, 0, 0, 0, said.ceiling))
            limits[(path, function)] += " WCET_MOST(%d, (embed_u64)(%s)); " % (number, said.ceiling)
            for key in wcet.below(code, (path, function)):
                if key[1] == head[5:]:
                    limited[key] += " wcet_most(%du); " % number
    totals = {}
    for key, bound in sorted(entries.items()):
        one = code.functions[key][0]
        for each in code.functions[key]:
            totals[(each.path, each.name)] = " WCET_ENTRY(%du, %s); " % (len(order), bound)
        order.append(wcet_code.Loop(key[0], key[1], "entry", 1, one.text.count("\n", 0, one.begin) + 1, 0, 0, 0, bound))
    for path, text in code.files.items():
        with open(os.path.join(wcet.ROOT, path), encoding="utf-8", newline="") as handle:
            raw = handle.read().replace("\r\n", "\n")
        puts = []
        for function in [one for one in own if one.path == path]:
            begins = totals.get((path, function.name), "") + limits[(path, function.name)] + limited[(path, function.name)]
            if begins:
                puts.append((function.begin + 1, 0, begins))
            if (path, function.name) in shares:
                puts.append((function.begin + 1, 0, " WCET_SHARE(%du); " % shares[(path, function.name)]))
            for loop in code.loops[(path, function.begin)]:
                number = len(order)
                order.append(loop)
                said = ceilings[(loop.path, loop.function, loop.head)]
                # A name of its own, because a function can have an n.
                top = "(embed_u64)(%s)" % re.sub(r"\bn\b", "wcet_n_%d" % number, said.ceiling)
                start = "embed_u64 wcet_turns_%d = 0u; " % number
                if said.value:
                    start += "const embed_u64 wcet_n_%d = (embed_u64)(%s); " % (number, said.value)
                start += "const embed_u64 wcet_top_%d = %s; " % (number, top)
                if said.mode == "all":
                    # The count is of the call, so it starts with the function.
                    puts.append((function.begin + 1, 0, " embed_u64 wcet_turns_%d = 0u; " % number))
                    start = start.replace("embed_u64 wcet_turns_%d = 0u; " % number, "")
                puts.append((loop.begin, 1, "{ " + start))
                puts.append((loop.body + 1, 1, " wcet_turn(%du, ++wcet_turns_%d, wcet_top_%d); %s" % (
                    number, number, number, shared[(loop.path, loop.function, loop.head)])))
                puts.append((loop.end, 0, " }"))
        for function, at, name, size, scale, said in sizes[path]:
            number = len(order)
            order.append(wcet_code.Loop(path, function.name, "size %s %s" % (name, size.text), 1, function.text.count("\n", 0, at) + 1,
                                        at, at, at, said.ceiling))
            top = "(embed_u64)(%s)" % re.sub(r"\bn\b", "((embed_u64)(%s))" % said.value, said.ceiling)
            # The function that is called refuses a null pointer, and this comes ahead of it.
            here = size.text if not size.pointer or size.pointer.startswith("&") else "((%s) ? (%s) : 0u)" % (size.pointer, size.text)
            call = "wcet_size(%du, %s, (embed_word)((%s) * (%s)))" % (number, top, here, scale)
            if said.mode == "parts":
                puts.append((function.begin + 1, 0, " embed_u64 wcet_parts_%d = 0u; " % number))
                call = "wcet_part(%du, %s, (embed_word)((%s) * (%s)), &wcet_parts_%d)" % (number, top, here, scale, number)
            # The argument goes through the counter behind a comma, so its value and its type stay.
            puts.append((size.begin, 1, " (%s, " % call))
            puts.append((size.end, 0, ")"))
        if puts:
            for at, _, new in sorted(puts, key=lambda one: (one[0], one[1]), reverse=True):
                raw = raw[:at] + new + raw[at:]
            out[path] = INCLUDE + raw
    return out, order


def plant():
    code = wcet_code.Code(wcet.ROOT)
    ceilings, bad = wcet.ceilings(code, wcet.ROOT)
    if bad:
        print("\n".join(bad))
        return 1
    if any(INCLUDE in text for text in code.files.values()):
        print("the counters are in this tree already")
        return 1
    rows, bad = wcet.rows_of(wcet.ROOT)
    if bad:
        print("\n".join(bad))
        return 1
    texts, order = planted(code, ceilings, bounds(code, ceilings, rows))
    for path, text in texts.items():
        with open(os.path.join(wcet.ROOT, path), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    os.makedirs(os.path.join(wcet.ROOT, "build"), exist_ok=True)
    with open(os.path.join(wcet.ROOT, "build", "wcet_loops.tsv"), "w", encoding="utf-8", newline="\n") as handle:
        for one in order:
            said = ceilings.get((one.path, one.function, one.head)) or wcet.said("define", one.ceiling, "")
            handle.write("\t".join((one.path, one.function, str(one.line), one.head, said.kind, said.text)) + "\n")
    print("%d loops and entries have a counter" % len(order))
    return 0


def read(folders):
    with open(os.path.join(wcet.ROOT, "build", "wcet_loops.tsv"), encoding="utf-8") as handle:
        order = [line.rstrip("\n").split("\t") for line in handle]
    most, over = collections.Counter(), {}
    files = sorted(name for folder in folders for name in glob.glob(os.path.join(folder, "*.turns")))
    for name in files:
        with open(name, encoding="utf-8") as handle:
            for line in handle:
                number, turns, top = [int(one) for one in line.split()]
                most[number] = max(most[number], turns)
                if turns > top:
                    over[number] = max(over.get(number, (0, 0, "")), (turns, top, os.path.basename(name)))
    bad = 0
    if not files:
        print("no program counted a loop: IDEMIP_WCET_TURNS must name a folder")
        return 1
    for number, (turns, top, program) in sorted(over.items()):
        path, function, line, head, kind, text = order[number]
        # The ceiling of a loop of chance is a number that it passes only with a small chance.
        bad += 1
        print("%s:%s %s: %d turns in %s, and the ceiling is %d: %s (%s)" % (path, line, function, turns, program, top, text, kind))
    # Some entries have no caller in any program, and docs/wcet.tsv shows them with no time.
    entries = [number for number, one in enumerate(order) if one[3] == "entry"]
    unseen = [one for number, one in enumerate(order) if number not in most and one[3] != "entry"]
    for path, function, line, head, _, _ in unseen:
        print("%s:%s %s: no program enters the loop: %s" % (path, line, function, head[:100]))
    print("%d loops, %d over their ceiling, %d not entered, %d programs" % (len(order) - len(entries), bad, len(unseen), len(files)))
    print("%d of %d entries have calls, each with its turns below the bound" % (sum(number in most for number in entries), len(entries))
          if not any(number in over for number in entries) else "an entry has more turns than its bound")
    return 1 if bad or unseen else 0


if __name__ == "__main__":
    words = sys.argv[1:]
    if words == ["plant"]:
        sys.exit(plant())
    if len(words) >= 2 and words[0] == "read":
        sys.exit(read(words[1:]))
    sys.exit(__doc__)
