#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""What a header can say and no full build contradicts, the names of the C library, and what a document says.

THE INITIALIZER CHECK. A namespace header declares its entries twice: once as members of an XNs
struct, and once as an aggregate initializer over that struct. When a capability guards a member
with #if and the initializer names it unconditionally, the pair compiles in the full build and only
in the full build - the reduced build reports "XNs has no member named ...", which is a name the
reader can see declared four lines above.

THE FRONT-DOOR CHECK. src/idemip.h is "the one header an application includes: every unit's
namespace, borrow map and constant", and nothing in the library includes it, so an omission is not
a build error anywhere - it is a unit the caller cannot reach and no compiler will say so. Every
header defining a namespace table has to be named in idemip.h's include closure, capability gate or
no: a header behind an #if that is off still has to be NAMED, because whether it contributes anything
is that header's own business.

THE LIBRARY CHECK. No file of this tree includes a header of the C library, calls a function of it, or has a type or a
macro of it. A header of another library can bring the declaration in, so the check reads the code and not only the
includes. The headers of embedded_types give the types and the null pointer, MMgr gives the memory and the text, and
test/support/idemip_os.h gives a program on this host the calls of its OS.

THE DOCUMENT CHECKS. A case that a document names is in a suite. Each row of a table has as many cells as the head of
that table, because a page shows a row with a cell too few and says nothing.

This reads the headers rather than building them, so it answers in a second where the capability
matrix takes minutes. It is the static half; the matrix is the other half, and neither replaces the
other - this cannot see a .c that names a guarded type, and the matrix cannot say which line.

    python tools/dev_env/guards.py

Exits nonzero when it finds one, so CI can run it as a gate.
"""
import os
import re
import subprocess
import sys

ROOT = os.getcwd()

# A namespace struct is the anonymous typedef that ends in an XNs tag, and the table is the one
# EMBED_TABLE_STORAGE of that type. The script matches both over the whole file, so it reads a header
# that carries two namespaces as two.
STRUCT = re.compile(r"typedef struct\s*\{(.*?)\}\s*(\w+Ns);", re.S)
TABLE = re.compile(r"EMBED_TABLE_STORAGE (\w+Ns) \w+ EMBED_UNUSED = \{(.*?)\};", re.S)
MEMBER = re.compile(r"\(\*(?:const\s+)?(\w+)\)")
SETS = re.compile(r"\.(\w+)\s*=")

# Anchored at the start of a line so the worked example inside idemip.h's own doc comment, whose
# lines begin " *   #include", is read as prose and not as an include.
INCLUDE = re.compile(r"^\s*#\s*include\s+\"(src/[\w/]+\.h)\"", re.M)

FRONT_DOOR = "src/idemip.h"

# C11 sec 7.1.2 has these headers.
LIBRARY = re.compile(
    r"^\s*#\s*include\s*[<\"](?:assert|complex|ctype|errno|fenv|float|inttypes|iso646|limits|locale|math|setjmp|signal"
    r"|stdalign|stdarg|stdatomic|stdbool|stddef|stdint|stdio|stdlib|stdnoreturn|string|tgmath|threads|time|uchar|wchar"
    r"|wctype)\.h[>\"]",
    re.M,
)


# A bar that starts or ends a cell. A bar with a backslash before it is text of the cell.
BAR = re.compile(r"(?<!\\)\|")

PLAIN_NAME = re.compile(r"[A-Za-z0-9._/+-]+\Z")


def guarded_spans(body):
    """The [start, end) ranges of body that sit inside any #if / #endif, however nested."""
    spans, stack = [], []
    for m in re.finditer(r"^\s*#\s*(if\w*|endif)\b", body, re.M):
        if m.group(1) == "endif":
            if stack:
                spans.append((stack.pop(), m.start()))
        else:
            stack.append(m.start())
    return spans


def inside(spans, pos):
    return any(a <= pos < b for a, b in spans)


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def headers():
    """Every header under src/, repo-relative and forward-slashed, in a stable order."""
    out = []
    for dirpath, _, names in os.walk(os.path.join(ROOT, "src")):
        for name in sorted(names):
            if name.endswith(".h"):
                path = os.path.join(dirpath, name)
                out.append(os.path.relpath(path, ROOT).replace(os.sep, "/"))
    return sorted(out)


def check_initializers(rel, text):
    """Members the struct guards and the table sets anyway. Returns how many."""
    bad = 0
    structs = {}
    for m in STRUCT.finditer(text):
        body, tag = m.group(1), m.group(2)
        spans = guarded_spans(body)
        structs[tag] = {mm.group(1): inside(spans, mm.start()) for mm in MEMBER.finditer(body)}

    for m in TABLE.finditer(text):
        tag, body = m.group(1), m.group(2)
        if tag not in structs:
            continue
        spans = guarded_spans(body)
        for mm in SETS.finditer(body):
            field = mm.group(1)
            if structs[tag].get(field) and not inside(spans, mm.start()):
                line = text[: m.start(2) + mm.start()].count("\n") + 1
                print(f"{rel}:{line}: {tag}.{field} is guarded in the struct and set unguarded")
                bad += 1
    return bad


def closure(rel):
    """Every header idemip.h names, directly or through one it names. #if is not consulted."""
    seen, stack = set(), [rel]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        try:
            text = read(cur)
        except OSError:
            continue
        stack.extend(m.group(1) for m in INCLUDE.finditer(text))
    return seen


def check_front_door(exporters):
    """Namespace headers the front door does not name. Returns how many."""
    reachable = closure(FRONT_DOOR)
    missing = [rel for rel in exporters if rel not in reachable]
    for rel in missing:
        print(f"{FRONT_DOOR}: does not include {rel}, which exports a namespace")
    return len(missing)


# The functions of C11 sec 7.21, 7.22, 7.24 and of POSIX that a program calls for its memory, its text and its files.
CALLS = (
    r"(mem(?:cpy|move|set|cmp|chr|mem|ccpy|rchr)|str(?:n?cpy|n?cat|n?cmp|n?casecmp|n?len|r?chr|r?str|casestr|c?spn"
    r"|pbrk|tok|tok_r|n?dup|error|coll|xfrm|l(?:cpy|cat)|to(?:d|f|ld|l|ll|ul|ull|imax|umax))|st[pr]n?cpy|b(?:copy|zero|cmp)"
    r"|v?(?:f|s|sn|d|as)?printf|v?[fs]?scanf|f?puts|f?putc|putchar|f?getc|getchar|f?gets|f(?:open|close|read|write|flush|seek|tell)"
    r"|perror|malloc|calloc|realloc|free|abort|exit|_Exit|atexit|getenv|system|setjmp|longjmp|qsort|bsearch|rand|srand"
    r"|ato(?:i|l|ll|f)|assert)")
CALLED = re.compile(r"(?<![\w.>])" + CALLS + r"\s*\(")
# The types and the macros of C11 sec 7.15, 7.16, 7.18, 7.19, 7.20 and 7.23. The operator sizeof gives a size_t, so
# EMBED_SIZEOF of embedded_types is in its place.
NAMES = (
    r"(u?int(?:_least|_fast)?(?:8|16|32|64)_t|u?int(?:ptr|max)_t|ssize_t|ptrdiff_t|wchar_t|max_align_t|NULL"
    r"|offsetof|bool|true|false|static_assert|alignas|alignof|noreturn|va_(?:list|start|arg|end|copy)"
    r"|U?INT(?:_LEAST|_FAST)?(?:8|16|32|64)_(?:MAX|MIN)|U?INT(?:8|16|32|64|MAX)_C|U?INT(?:PTR|MAX)_(?:MAX|MIN)|SIZE_MAX"
    r"|PTRDIFF_(?:MAX|MIN)|size_t|sizeof)")
STANDARD = re.compile(r"(?<![\w.])" + NAMES + r"\b")
# Each match of the two is a whole word. A file with none of these words needs no search of its whole text.
WORD = re.compile(r"\w+")
BANNED = re.compile(CALLS + "|" + NAMES)
# A function of this tree or of its tests that has one of those names is a definition or a prototype, and not a call.
QUIET = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)


def without_text(text):
    """The text with a space for each comment and each string. The number of each line stays."""
    return QUIET.sub(lambda one: " " + "\n" * one.group(0).count("\n"), text)


def check_library():
    """Count each include of a header of the C library, and each name of it, in a C file of this tree."""
    bad = 0
    for top in ("src", "test", "tools", "examples"):
        for folder, _, names in os.walk(os.path.join(ROOT, top)):
            for name in sorted(names):
                if name.endswith((".c", ".h")):
                    rel = os.path.relpath(os.path.join(folder, name), ROOT).replace(os.sep, "/")
                    text = read(rel)
                    for m in LIBRARY.finditer(text):
                        print("%s:%d: %s" % (rel, text.count("\n", 0, m.start()) + 1, m.group(0).strip()))
                        bad += 1
                    code = without_text(text)
                    if not any(BANNED.fullmatch(word) for word in set(WORD.findall(code))):
                        continue
                    for m in CALLED.finditer(code):
                        print("%s:%d: a call of %s" % (rel, code.count("\n", 0, m.start()) + 1, m.group(1)))
                        bad += 1
                    for m in STANDARD.finditer(code):
                        print("%s:%d: the standard name %s" % (rel, code.count("\n", 0, m.start()) + 1, m.group(1)))
                        bad += 1
    return bad


def strange_names(names):
    return [name for name in names if not PLAIN_NAME.match(name)]


def check_names():
    """A tracked file has a name that each file system takes. Any other name is one of a stray copy."""
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, stdout=subprocess.PIPE, check=True).stdout.decode("utf-8")
    strange = strange_names(name for name in listed.split("\0") if name)
    for name in strange[:10]:
        print(ascii(name))
    return len(strange)


def cases():
    """Each case, and each suite, that a document can name."""
    out = set()
    for folder, _, names in os.walk(os.path.join(ROOT, "test")):
        out.add(os.path.basename(folder))
        for name in names:
            if name.endswith(".c") and name != "unity_runner.c":
                out.update(re.findall(r"^void (test_\w+)\(void\)", read(os.path.relpath(os.path.join(folder, name), ROOT)), re.M))
    return out


def check_documents():
    """A document names a case as the evidence for a sentence, so the case must be there."""
    known, bad = cases(), 0
    folder = os.path.join(ROOT, "docs")
    for name in sorted(os.listdir(folder)):
        if name.endswith(".md"):
            text = read("docs/" + name)
            for m in re.finditer(r"`(test_\w+)`", text):
                if m.group(1) not in known:
                    print("docs/%s:%d: no suite has %s" % (name, text.count("\n", 0, m.start()) + 1, m.group(1)))
                    bad += 1
    return bad


def documents():
    """The Markdown files at the top of the tree and those under docs/."""
    names = [name for name in os.listdir(ROOT) if name.endswith(".md")]
    for folder, _, inner in os.walk(os.path.join(ROOT, "docs")):
        names += [os.path.relpath(os.path.join(folder, name), ROOT).replace(os.sep, "/") for name in inner if name.endswith(".md")]
    return sorted(names)


def check_tables():
    """Count each row of a table that does not have the number of cells of its head."""
    bad = 0
    for name in documents():
        wide, code = 0, False
        for at, line in enumerate(read(name).split("\n"), 1):
            code ^= line.startswith("```")
            if code or not line.startswith("|"):
                wide = 0
                continue
            cells = len(BAR.findall(line)) - 1
            wide = wide or cells
            if cells != wide:
                print("%s:%d: the row has %d cells, and the head of its table has %d" % (name, at, cells, wide))
                bad += 1
    return bad


def main():
    bad = 0
    exporters = []
    for rel in headers():
        text = read(rel)
        bad += check_initializers(rel, text)
        if TABLE.search(text):
            exporters.append(rel)

    if not exporters:
        print("src/ has no namespace table that this tool can read")
        return 1
    front = check_front_door(exporters)
    library = check_library()
    names = check_names()
    named = check_documents()
    tables = check_tables()

    if bad:
        print(f"\n{bad} initializer(s) name a member their own #if can remove")
    if front:
        print(f"\n{front} namespace(s) are unreachable from {FRONT_DOOR}")
    if library:
        print(f"\n{library} include(s) of a header of the C library, or name(s) of it")
    if names:
        print(f"\n{names} tracked file(s) with a name that is not plain")
    if named:
        print(f"\n{named} case(s) of a document that no suite has")
    if tables:
        print(f"\n{tables} row(s) of a table with a wrong number of cells")
    if bad or front or library or names or named or tables:
        return 1
    print(f"every namespace table matches its struct, and {FRONT_DOOR} names all {len(exporters)}")
    print("no file includes a header of the C library or has a name of it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
