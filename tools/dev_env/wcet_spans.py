# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The functions of MMgr that go over a span, for tools/dev_env/wcet.py, and the sizes that only a compiler has.

MMgr copies, fills, compares and searches for the library. The tool does not read its source, because MMgr has its own forms.
So this file has a model of each function: one loop, whose ceiling has the turns of all the loops of the function together. A
length goes to it from a call as to any other function. test/wcet/spans.c tests each ceiling for each size up to SWEEP and for
each place of the two spans in a lane, with a counter in each loop of MMgr.

The size of a struct is a constant that the text does not show. tools/dev_env/wcet_sizes.tsv has it for each call, from the build
that counts the turns. That build fails where a size is another one.
"""
import os
import re

import wcet_code

MODEL = "deps/mmgr"  # the path of the model, which is no file of the library
SIZES = "tools/dev_env/wcet_sizes.tsv"
KIND = "object"
SWEEP = 1100
# A word each turn, and what is ahead of the first word and behind the last one.
WORDS = "n / EMBED_SIZEOF(embed_word) + 2 * EMBED_SIZEOF(embed_word)"
# The same for a search or a compare, which can step an octet at a time over a lane of 16 octets at each end.
LANES = "n / EMBED_SIZEOF(embed_word) + 32"
FUNCTIONS = {
    "mmgr_memor_cpy": ("memor", "cpy", "bytes", WORDS),
    "mmgr_memor_move_up": ("memor", "move_up", "bytes", WORDS),
    "mmgr_memor_move_down": ("memor", "move_down", "bytes", WORDS),
    "mmgr_memor_set": ("memor", "set", "bytes", WORDS),
    "mmgr_memor_cmp": ("memor", "cmp", "bytes", LANES),
    "mmgr_memor_chr": ("memor", "chr", "bytes", LANES),
    "mmgr_proxim_read": ("proxim", "read", "size", WORDS),
    "mmgr_cellul_len": ("cellul", "len", "cap", LANES),
    "mmgr_buf_zero": ("", "", "size", WORDS),
    # The words of the locks, and the table of three words for each lock. MMgr has two words of locks at most.
    "mmgr_anular_init": ("anularis", "init", "", "8 * EMBED_WORD_BITS + 32"),
}


def model():
    """The text of the model."""
    out = []
    for name, (table, _, member, _) in FUNCTIONS.items():
        shown, length = ("const SpanCfg *c", "c->" + (member or "more")) if table else ("void *at, embed_word size", "size")
        out.append("void %s(%s)\n{\n    while (%s)\n    {\n    }\n}\n" % (name, shown, length))
    return "".join(out)


def entries():
    """Each entry of a namespace of MMgr to its function."""
    return {(table, entry): name for name, (table, entry, _, _) in FUNCTIONS.items() if table}


def lines():
    """(path, function, head) to the ceiling of each loop of the model and the text of its length."""
    out = {}
    for name, (table, _, member, ceiling) in FUNCTIONS.items():
        length = "c->" + (member or "more") if table else "size"
        out[(MODEL, name, "while " + length)] = (ceiling, length)
    return out


def is_span(text):
    """Whether a ceiling is one of the model. A page has them for no entry, because each entry has some."""
    return text.endswith((WORDS[1:], LANES[1:]))


def is_object(text):
    """Whether a length is a constant that a compiler alone has: it has a size in it, and no name of a variable outside of one."""
    text = re.sub(r"EMBED_SIZEOF\s*\((?:[^()]|\([^()]*\))*\)", "1", wcet_code.simple(text))
    return wcet_code.is_constant(text)


def sizes(root):
    """(path, function, head) to the octets, from the table."""
    path, out = os.path.join(root, *SIZES.split("/")), {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                if not line.startswith("#"):
                    where, function, head, octets = line.rstrip("\n").split("\t")
                    out[(where, function, head)] = octets
    return out


def sizes_text(rows):
    head = ["# The octets of each length that is the size of a type or of an object, at the default sizes. tools/dev_env/wcet_count.py",
            "# writes it from the build that counts the turns, and fails where it is another number.",
            "# file, function, size and the function that is called and the text, octets"]
    return "\n".join(head + ["\t".join(row) for row in sorted(rows)]) + "\n"


def planted(root):
    """The files of MMgr in the tree at @p root with a counter in each loop of theirs, and how many loops that is."""
    out, count = {}, 0
    home = os.path.join(root, "deps", "mmgr", "src")
    for name in ("memoria_operor/memoria_operor.c", "proximus_operor/proximus_operor.c", "locus_carcerum/locus_carcerum.c",
                 "cellularum_laboro/cellularum_laboro.c", "memoria_anularis/memoria_anularis.c"):
        path = os.path.join(home, *name.split("/"))
        with open(path, encoding="utf-8", newline="") as handle:
            raw = handle.read().replace("\r\n", "\n")
        text = wcet_code.COMMENT.sub(wcet_code.blank, raw)
        places = [loop.body + 1 for one in wcet_code.functions(name, text) for loop in wcet_code.loops(one)]
        count += len(places)
        for at in sorted(places, reverse=True):
            raw = raw[:at] + " g_wcet_mmgr++; " + raw[at:]
        # MMgr has the variable itself, because the library comes ahead of it at the link.
        own = "extern unsigned long long g_wcet_mmgr;\n" + ("unsigned long long g_wcet_mmgr;\n" if "memoria_operor" in name else "")
        out[path] = own + raw
    return out, count


def header():
    """The ceilings of the model for test/wcet/spans.c."""
    out = ["#define WCET_SPAN_SWEEP %uu\n" % SWEEP]
    for name, (_, _, _, ceiling) in FUNCTIONS.items():
        out.append("#define WCET_SPAN_%s(n) (%s)\n" % (name[5:], ceiling.replace("n /", "(embed_u64)(n) /")))
    return "".join(out)
