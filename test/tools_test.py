#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The proof of the gates: each one finds what it says that it finds.

A gate that passes says something only where it can fail. This file has the requirements of each gate, and for each
requirement a defect. The defect goes into a copy of this tree, in the C that this tree is written in, and the gate must
fail and must name it. Before that, the gate must pass on the copy with no defect.

Four rules make the proof whole:

  - Each command that a workflow or `harness.py check` runs has an entry here. A gate with no entry fails.
  - A sweep puts the defect at each place where it can be: each namespace header, each counter.
  - Each function of a gate goes empty in turn, and a requirement must then fail. So no part of a gate is idle.
  - Each gate fails for a tree in which it finds nothing to read.

DO-330 has these objectives for a verification tool: its operational requirements are written, they are complete, and the
tool meets them where it is used (Table T-0, objectives 2, 5, 6 and 7). ISO 26262-8 sec 11.4.9 adds the reaction to input
that is not normal, and the known limits.

    python test/tools_test.py               the proof
    python test/tools_test.py --only guards
    python test/tools_test.py --list        the requirements and the limits of each gate
"""
import argparse
import ast
import collections
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PARTS = ("src", "test", "tools", "docs/learn", "docs/threat-model.md", "docs/wcet.md", "docs/wcet.tsv", ".github", "CMakeLists.txt")
WORKERS = min(8, os.cpu_count() or 4)

# @c elsewhere has the functions of a gate that another proof drives.
Gate = collections.namedtuple("Gate", "command files needs limits elsewhere", defaults=((),))
Need = collections.namedtuple("Need", "text plant says")


# --- the defects -----------------------------------------------------------------


def path_of(tree, name):
    return os.path.join(tree, *name.split("/"))


def read(tree, name):
    with open(path_of(tree, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def write(tree, name, text):
    os.makedirs(os.path.dirname(path_of(tree, name)), exist_ok=True)
    with open(path_of(tree, name), "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def swap(name, old, new):
    """A defect that changes one place of a file. The place must be there, or the proof is about nothing."""
    def plant(tree):
        text = read(tree, name)
        assert old in text, "%s has no %r" % (name, old)
        write(tree, name, text.replace(old, new, 1))
    return plant


def add(name, text):
    """A defect at the end of a file, which can be a new one."""
    def plant(tree):
        before = read(tree, name) if os.path.exists(path_of(tree, name)) else ""
        write(tree, name, before + text)
    return plant


def tracked(name):
    def plant(tree):
        write(tree, name, "x\n")
        subprocess.run(["git", "add", "-f", name], cwd=tree, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return plant


def field(use):
    """A unit with one more field in its borrow, and @p use as the code that touches it."""
    return add("src/planted/planted.c", """
typedef struct
{
    embed_u32 kept;
    embed_u32 planted[4];
} PlantedCtx;
#define PLANTED_CTX(w) ((PlantedCtx *)(void *)((w) + 0u))
embed_u32 planted_use(embed_u8 *work, const embed_u8 *from)
{
    PlantedCtx *const ctx = PLANTED_CTX(work);
    ctx->kept = 1u;
    %s
    return ctx->kept;
}
""" % use)


TABLE = """
typedef struct
{
    void (*%(form)sfirst)(embed_u8 *work);
#if IDEMIP_ENABLE_PLANTED
    embed_u32 (*%(form)ssecond)(embed_u8 *work);
#endif
} PlantedNs;
EMBED_TABLE_STORAGE PlantedNs Planted EMBED_UNUSED = {.first = idemip_planted_first, .second = idemip_planted_second};
"""


def table(form):
    def plant(tree):
        add("src/planted/planted.h", TABLE % {"form": form})(tree)
        add("src/idemip.h", '\n#include "src/planted/planted.h"\n')(tree)
    return plant


def case(text):
    return swap("test/unit/ip/test_ip4_forward/test_ip4_forward.c", "void setUp(void)", text + "\nvoid setUp(void)")


# --- the gates -----------------------------------------------------------------------

GUARDS = Gate(
    ["tools/dev_env/guards.py"], ["tools/dev_env/guards.py"],
    [
        Need("a document that names a case which no suite has", add("docs/threat-model.md", "\n`test_planted_case`\n"),
             r"docs/threat-model\.md:\d+: no suite has test_planted_case"),
        Need("a row of a table with a cell too few", add("docs/threat-model.md", "\n| one | two |\n| --- | --- |\n| three |\n"),
             r"docs/threat-model\.md:\d+: the row has 1 cells, and the head of its table has 2"),
        Need("a row of the README with a cell too many", add("README.md", "\n| one |\n| --- |\n| `a\\|b` | three |\n"),
             r"README\.md:\d+: the row has 2 cells, and the head of its table has 1"),
        Need("a table sets a member that its struct has under an #if, for a member with const",
             table("const "), r"src/planted/planted\.h:\d+: PlantedNs\.second is guarded"),
        Need("the same for a member with no const", table(""), r"src/planted/planted\.h:\d+: PlantedNs\.second is guarded"),
        Need("src/idemip.h does not reach a header with a namespace",
             add("src/planted/planted.h", (TABLE % {"form": "const "}).replace(", .second = idemip_planted_second", "")),
             r"src/idemip\.h: does not include src/planted/planted\.h"),
        Need("a file of src/ includes a header of the C library", add("src/ip/ipv4.c", "\n#include <string.h>\n"),
             r"src/ip/ipv4\.c:\d+: #include <string\.h>"),
        Need("a file of test/ includes one, with quotation marks", add("test/support/router.h", '\n#  include "stdint.h"\n'),
             r'test/support/router\.h:\d+: #  include "stdint\.h"'),
        Need("a file of test/ calls a function of the C library that another header declares",
             add("test/unit/ip/test_ip4_forward/test_ip4_forward.c", "\nstatic void planted(char *out)\n{\n    snprintf(out, 2u, \"x\");\n}\n"),
             r"test_ip4_forward\.c:\d+: a call of snprintf"),
        Need("a file of src/ calls one, with no header", add("src/ip/ipv4.c", "\nvoid planted(void *out);\nvoid planted(void *out)\n{\n    memset(out, 0, 4u);\n}\n"),
             r"src/ip/ipv4\.c:\d+: a call of memset"),
        Need("a file of src/ has a type of the C library", add("src/ip/ipv4.c", "\nuint8_t planted;\n"),
             r"src/ip/ipv4\.c:\d+: the standard name uint8_t"),
        Need("a file of src/ has the size type of it", add("src/ip/ipv4.c", "\nsize_t planted;\n"),
             r"src/ip/ipv4\.c:\d+: the standard name size_t"),
        Need("a file of src/ has the operator sizeof", add("src/ip/ipv4.c", "\nenum { PLANTED = sizeof(int) };\n"),
             r"src/ip/ipv4\.c:\d+: the standard name sizeof"),
        Need("a file of src/ has a macro of it", add("src/ip/ipv4.c", "\nvoid *planted = NULL;\n"),
             r"src/ip/ipv4\.c:\d+: the standard name NULL"),
        Need("a header of test/ has the offset of a member from it",
             add("test/support/router.h", "\nenum { PLANTED = offsetof(NodeUnits, stats) };\n"),
             r"test/support/router\.h:\d+: the standard name offsetof"),
        Need("a tracked file has a name of a stray copy", tracked("src/a stray copy.c"), r"'src/a stray copy\.c'"),
    ],
    ["It reads the text of a header and does not run the preprocessor. An #if inside a macro is not seen.",
     "A guard and the guard of the initializer can be different conditions. The builds of each feature see that."])

DEAD = r"src/planted/planted\.c: PlantedCtx\.planted is written 1 time\(s\) and read none"
DEADSTATE = Gate(
    ["tools/dev_env/deadstate.py"], ["tools/dev_env/deadstate.py"],
    [
        Need("a field that only an assignment touches", field("ctx->planted = 1u;"), DEAD),
        Need("a field of which only an element has a value", field("ctx->planted[from[0] & 3u] = 1u;"), DEAD),
        Need("a counter that only its own statement reads", field("ctx->planted++;"), DEAD),
        Need("a field that adds to itself", field("ctx->planted = ctx->planted + 1u;"), DEAD),
        Need("the destination of memor.cpy", field("EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->planted, .src = from, .bytes = 4u);"), DEAD),
        Need("the destination of memor.set", field("EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->planted, .val = 0, .bytes = 4u);"), DEAD),
        Need("the destination of proxim.read", field("EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->planted, .at = from, .size = 4u);"), DEAD),
        Need("the value of embed_stored_u64_table.set",
             field("EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->planted, .count = 1u);"), DEAD),
        Need("the argument of mmgr_buf_zero", field("mmgr_buf_zero(ctx->planted, 16u);"), DEAD),
        Need("the first argument of a helper of the name _copy", field("planted_copy(ctx->planted, from);"), DEAD),
    ],
    ["A field with a name that another struct of the file has too can hide behind the reads of that one.",
     "A field that code reads and then does not use counts as read.",
     "A struct that no cast of the form (Tag *)(void *) reaches is not state of a borrow."])

COUNTERS = Gate(
    ["tools/dev_env/counters.py"], ["tools/dev_env/counters.py"],
    [
        Need("a counter of stats.h that no code of src/ names",
             swap("src/core/stats.h", "IDEMIP_STAT_IP4_IN_RECEIVES = 0,", "IDEMIP_STAT_IP4_IN_RECEIVES = 0, IDEMIP_STAT_PLANTED,"),
             r"PLANTED\n1 counter\(s\) read zero forever"),
        Need("a comment that names a counter does not write it",
             lambda tree: (swap("src/core/stats.h", "IDEMIP_STAT_IP4_IN_RECEIVES = 0,",
                                "IDEMIP_STAT_IP4_IN_RECEIVES = 0, IDEMIP_STAT_PLANTED,")(tree),
                           add("src/ip/ipv4.c", "\n// IDEMIP_STAT_PLANTED\n")(tree)), r"PLANTED\n1 counter\(s\) read zero forever"),
        Need("a counter of the register that src/ writes",
             add("src/ip/ipv4.c", "\nstatic const int planted = IDEMIP_STAT_TCP_CURR_ESTAB;\n"),
             r"TCP_CURR_ESTAB\n1 counter\(s\) are reachable now"),
        Need("a counter of the register that stats.h does not declare",
             swap("tools/dev_env/counters.py", "IF_SPEED IF_HIGH_SPEED", "IF_SPEED PLANTED IF_HIGH_SPEED"), r"PLANTED\n1 counter\(s\) are not in the enum"),
    ],
    ["It finds the name of a counter in code. The cases of the units show that the code counts the right event."])

ENTRIES = Gate(
    ["test/unwired_entries.py"], ["test/unwired_entries.py"],
    [
        Need("an entry of a unit that no code of src/ calls and test/entries.txt does not have",
             add("src/planted/planted.h", (TABLE % {"form": "const "}).replace("#if IDEMIP_ENABLE_PLANTED\n", "").replace("#endif\n", "")),
             r"Planted\.first: no code of src/ calls it"),
        Need("a comment that names an entry does not call it",
             lambda tree: (add("src/planted/planted.h", TABLE % {"form": "const "})(tree),
                           add("src/ip/ipv4.c", "\n// Planted.first(work); idemip_planted_first(work);\n")(tree)),
             r"Planted\.first: no code of src/ calls it"),
        Need("the stack stops to call an entry", swap("src/core/tick.c", "ArpTable.dequeue(", "planted("), r"ArpTable\.dequeue: no code of src/ calls it"),
        Need("a line of the register for an entry that src/ calls",
             add("test/entries.txt", "\n[planted]\nIp4Route lookup\n"), r"Ip4Route\.lookup is there, and src/ calls it"),
        Need("a line of the register for no entry", add("test/entries.txt", "\n[planted]\nPlanted none\n"),
             r"Planted\.none is there, and there is no such entry"),
    ],
    ["It finds a call in the text. A call that no path reaches is for the coverage to show.",
     "An entry that does not take a borrow is not in it."])

SUITES = Gate(
    ["test/harness.py", "suites", "--strict"], ["test/harness.py"],
    [
        Need("a case under a conditional that the runner cannot have",
             case("#if PLANTED_CONDITION\nvoid test_planted(void)\n{\n}\n#endif"), r"test_ip4_forward\s+test_planted"),
        Need("a case under an #else", case("#if IDEMIP_ENABLE_TCP\n#else\nvoid test_planted(void)\n{\n}\n#endif"),
             r"test_ip4_forward\s+test_planted"),
        Need("a function of the shape of a case that no runner calls", case("void tets_planted(void)\n{\n}"),
             r"test_ip4_forward\s+tets_planted"),
    ],
    ["A static function that is never called is for the warnings of the compiler."])

QUOTE = "src/pmtu/pmtu4.c"
QUOTATIONS = Gate(
    ["tools/dev_env/rfc.py", "--audit"], ["tools/dev_env/rfc.py"],
    [
        Need("a quotation that differs from its document by one word",
             add(QUOTE, '\n// RFC 791 sec 3.1: "Every internet module must be able to forward a datagram of 69 octets without further fragmentation."\n'),
             r"src/pmtu/pmtu4\.c:\d+: no document this comment cites contains"),
        Need("a true quotation of another document than the one that the comment names",
             add(QUOTE, '\n// RFC 768: "Every internet module must be able to forward a datagram of 68 octets without further fragmentation."\n'),
             r"src/pmtu/pmtu4\.c:\d+: no document this comment cites contains"),
        Need("a line of rfc_exempt.txt that matches no quotation",
             add("tools/dev_env/rfc_exempt.txt", "\na planted sentence that no comment of the tree has\n"), r"1 entries in rfc_exempt\.txt match no quotation"),
        Need("a quotation that names no document",
             lambda tree: write(tree, "src/planted/planted.c", '// It says "a sentence of no document at all here".\nint planted;\n'),
             r"src/planted/planted\.c:1  a sentence of no document"),
        Need("a comment with an odd number of quotation marks",
             add(QUOTE, '\n// RFC 791 sec 3.1: "one that opens and does not close, and then "another sentence of the same comment."\n'),
             r"[1-9]\d* in a comment whose quote marks do not pair"),
    ],
    ["A quotation of less than 16 characters, or of one word, is not checked.",
     "A quotation that starts with punctuation is not checked. The tool prints how many there are.",
     "It compares words. That the clause is the right one is for the traceability matrix and a person."])

MARKS = Gate(
    ["tools/dev_env/marks.py"], ["tools/dev_env/marks.py"],
    [
        Need("a mark in a function with no comment that says why",
             add("src/ip/ipv4.c", "\nint planted(int one);\nint planted(int one)\n{\n    return one; // GCOVR_EXCL_LINE\n}\n"),
             r"src/ip/ipv4\.c:\d+: a mark with no reason"),
        Need("a mark whose comment gives another matter",
             add("src/ip/ipv4.c", "\n// This one gives the number back.\nint planted(int one);\nint planted(int one)\n{\n"
                                  "    // The caller measured it.\n    return one; // GCOVR_EXCL_BR_LINE\n}\n"),
             r"src/ip/ipv4\.c:\d+: a mark with no reason"),
    ],
    ["It reads that a reason is there. That the reason is true is for a person.",
     "A mark that hides nothing shows only with the reports of gcovr. `build_proof.py marks` has the proof of that part."],
    ("lines_of",))


DEFECTS = "tools/dev_env/regress.txt"
REGRESS = Gate(
    ["tools/dev_env/regress.py"], ["tools/dev_env/regress.py", DEFECTS],
    [
        Need("a repair that is no longer in its file", swap("src/icmp/icmp_in.c", "    if (io->dst == 0u)\n", "    if (io->dst == 1u)\n"),
             r"has a repair that is not in src/icmp/icmp_in\.c one time"),
        Need("a repair that is in its file two times", add("src/icmp/icmp_in.c", "\n    if (io->dst == 0u)\n"),
             r"has a repair that is not in src/icmp/icmp_in\.c one time"),
        Need("a case that is not in its suite",
             add(DEFECTS, "\n[planted]\nsrc/checksum.c\ntest_checksum.test_planted\n-// The Internet checksum\n+// A\n"),
             r"\[planted\] names a case that is not in its suite: test_checksum\.test_planted"),
        Need("a suite that is not there", add(DEFECTS, "\n[planted]\nsrc/checksum.c\ntest_planted.test_planted\n-// A\n+// B\n"),
             r"\[planted\] names a case that is not in its suite: test_planted\.test_planted"),
        Need("a defect that is the same as the repair", swap(DEFECTS, "+    if (EMBED_FALSE)\n", "+    if (way->echo)\n"),
             r"has a defect that is the same as the repair"),
        Need("a file that is not of the library", swap(DEFECTS, "src/tcp/tcp_in.c\n", "test/tcp_in.c\n"),
             r"names a file that is not in src/: test/tcp_in\.c"),
        Need("two defects with one name", swap(DEFECTS, "[the reset of a connection has no timestamp]", "[a reset with no ACK bit has no TSecr]"),
             r"\[a reset with no ACK bit has no TSecr\] is there 2 times"),
        Need("a part with no code", add(DEFECTS, "\n[planted]\nsrc/checksum.c\ntest_checksum.test_planted\n"),
             r"\[planted\] needs a file, a case and the code of the repair"),
        Need("a line ahead of the first name", swap(DEFECTS, "\n[a TSecr", "\nsrc/tcp/tcp_in.c\n[a TSecr"), r"a line ahead of the first name"),
        Need("a line that is no code", swap(DEFECTS, "\n+    if (EMBED_FALSE)\n", "\n    if (EMBED_FALSE)\n"), r"has a line that is no code"),
    ],
    ["A repair with no part in the register does not show. The person who makes the repair writes the part.",
     "That the case fails for the defect shows only in a build. `build_proof.py regress` has the proof of that part."],
    ("whole", "with_defect", "shown", "finders", "controls", "measure"))


def hexed(name, after):
    """A defect that changes the first hexadecimal digit behind @p after in a file."""
    def plant(tree):
        text = read(tree, name)
        at = text.index(after) + len(after)
        write(tree, name, text[:at] + ("0" if text[at] != "0" else "1") + text[at + 1:])
    return plant


def everywhere(name, old, new):
    def plant(tree):
        text = read(tree, name)
        assert old in text, "%s has no %r" % (name, old)
        write(tree, name, text.replace(old, new))
    return plant


def shorter(name, row):
    """A defect that takes a row out of a table."""
    def plant(tree):
        text = read(tree, name)
        at = text.index(row)
        write(tree, name, text[:at] + text[text.index("\n", at) + 1:])
    return plant


KAT = "test/unit/crypto/test_crypto_kat/kat_data.inc"
RSA_KAT = "test/unit/crypto/test_rsa_kat/rsa_kat_data.inc"
TABLES = Gate(
    ["tools/crypto/test_gen_crypto_vectors.py"], ["tools/crypto/gen_crypto_vectors.py"],
    [
        Need("a digit of a table that its vector does not have", hexed(KAT, "KAT_X25519[] = {\n    {1, \""), r"kat_data\.inc differs"),
        Need("a vector that changed and whose table did not", hexed("test/vectors/rfc8439_poly1305.json", '"tag": "'), r"kat_data\.inc differs"),
        Need("a row that the table does not have", shorter(KAT, "    {1, "), r"kat_data\.inc differs"),
        Need("a verdict of the table that its vector does not have",
             lambda tree: write(tree, RSA_KAT, re.sub(r'", 1\},\n', '", 0},\n', read(tree, RSA_KAT), count=1)), r"rsa_kat_data\.inc differs"),
    ],
    ["It compares the tables with test/vectors. The gate of the sources has test/vectors itself.",
     "That a suite fails for a wrong table is for `build_proof.py vectors`."])

SOURCES = Gate(
    ["tools/crypto/test_curate_crypto_vectors.py"], ["tools/crypto/curate_crypto_vectors.py"],
    [
        Need("a signature that openssl does not make", hexed("test/vectors/openssl_rsa_2048_sign.json", '"sig": "'),
             r"FAIL: test_the_openssl_signatures_match_the_tree"),
        Need("a vector of an RFC that differs from the RFC", hexed("test/vectors/rfc5869_hkdf_sha256.json", '"okm": "'),
             r"FAIL: test_the_rfc_vectors_match_the_tree"),
        Need("a file of Wycheproof from another commit", hexed("test/vectors/wycheproof_x25519.json", '"commit": "'),
             r"FAIL: test_the_pins_are_the_commits_of_the_tree"),
        Need("a set of vectors with nothing that a peer forged",
             everywhere("test/vectors/wycheproof_aes_128_gcm.json", '"result": "invalid"', '"result": "valid"'),
             r"FAIL: test_the_aead_vectors_of_the_tree_have_both_outcomes"),
        Need("a vector of Wycheproof that differs from its file", hexed("test/vectors/wycheproof_ed25519.json", '"sig": "'),
             r"FAIL: test_each_file_of_wycheproof_has_its_digest"),
    ],
    ["The run needs no network. The digests in the cases stand for the files that the script fetched.",
     "It needs openssl, which makes the signatures of RSA again."])

ELSEWHERE = {
    "test/harness_test.py": "these are the cases of test/harness_build.py",
    "test/tracematrix_test.py": "these are the cases of the traceability tools",
    "test/acvp_test.py": "these are the cases of test/acvp/acvp.py, with a wrong engine of each kind",
    "test/tools_test.py": "this file",
    "tools/dev_env/tracematrix.py": "test/tracematrix_test.py, and `tracematrix.py --prove` with a defect in each linked function",
    "test/behavior_test.py": "these are the cases of tools/dev_env/behavior.py",
    "tools/dev_env/behavior.py": "test/behavior_test.py, with a page that differs in each way",
    "tools/dev_env/tracemutate.py": "test/tracematrix_test.py, and each file passes with no fault before it has one",
    "tools/dev_env/eachoff.py": "test/harness_test.py",
    "tools/dev_env/objects.py": "`test/build_proof.py objects`, with a defect of each kind in the library and each function empty in turn",
    "test/wcet/wcet_test.py": "it has the cases of the tools behind docs/wcet.md, and `test/build_proof.py wcet-turns` and wcet-times plant "
                              "a defect into the programs",
    "test/coupling/coupling_test.py": "it has the cases of tools/dev_env/coupling.py, and `test/build_proof.py coupling` plants a defect of each kind",
    "test/verify/verify_test.py": "it has the cases of test/verify/verify.py, and `test/build_proof.py verify-behavior`, verify-ir and verify-code "
                                 "plant a defect of each kind",
    "test/analyzers/codeql.py": "test/analyzers/codeql_test.py, and its `corpus` part, which the workflow of CodeQL runs",
    "test/analyzers/codeql_test.py": "it has the cases of test/analyzers/codeql.py, and `codeql.py corpus` gives the analyzer files with known defects",
    "test/analyzers/versions_test.py": "it has the cases of tools/dev_env/versions.py",
    "tools/dev_env/versions.py": "test/analyzers/versions_test.py, with a workflow of each kind",
    "test/build_proof.py": "it is the proof of the builds, and each job of CI runs its part of it",
    "test/manifest_test.py": "these are the cases of tools/dev_env/manifest.py",
    "tools/dev_env/manifest.py": "test/manifest_test.py, with a defect of each kind in a repository of its own",
    "test/fuzz/seed_corpus.py": "it writes inputs, and it judges nothing",
    "test/fuzz/mutate.py": "it writes inputs, and it judges nothing",
    "test/fuzz/message_corpus.py": "it writes inputs, and it judges nothing",
}
# Each text is in two parts, so that this file does not have the form that the gate looks for.
SECRETS = Gate(
    ["tools/dev_env/secrets_scan.py"], ["tools/dev_env/secrets_scan.py"],
    [
        Need("a private key", add("src/checksum.c", "/*\n-----BEGIN EC " + "PRIVATE KEY-----\n" + "MHcCAQEE" * 6 + "\n-----END EC PRIVATE KEY-----\n*/\n"),
             r"src/checksum\.c:\d+: a private key"),
        Need("a token of GitHub", add("test/harness.py", "# gh" + "p_" + "a1B2" * 9 + "\n"), r"test/harness\.py:\d+: a token of GitHub"),
        Need("a token of SonarQube", add("README.md", "sq" + "u_" + "0a1b2c3d" * 5 + "\n"), r"README\.md:\d+: a token of SonarQube"),
        Need("a key of AWS", add("CMakeLists.txt", "# AK" + "IA" + "ABCD2345" * 2 + "\n"), r"CMakeLists\.txt:\d+: a key of AWS"),
        Need("a key of Google", add("src/clock.c", "// AI" + "za" + "abcde" * 7 + "\n"), r"src/clock\.c:\d+: a key of Google"),
        Need("a token of Slack", add("src/clock.c", "// xo" + "xb-" + "0123456789-" * 3 + "a\n"), r"src/clock\.c:\d+: a token of Slack"),
        Need("a token of a package index", add("src/clock.c", "// np" + "m_" + "abCD" * 9 + "\n"), r"src/clock\.c:\d+: a token of a package index"),
        Need("a JSON Web Token", add("src/clock.c", "// ey" + "J" + ("a" * 20 + ".ey") + "a" * 20 + "." + "b" * 20 + "\n"),
             r"src/clock\.c:\d+: a JSON Web Token"),
        Need("a password in an address", add("CMakeLists.txt", "# https://person:" + "hunter22" + "@example.com/\n"),
             r"CMakeLists\.txt:\d+: a password in an address"),
        Need("a password as a literal", add("test/harness.py", "PASS" + "WORD = \"correct horse\"\n".replace(" horse", "horse")),
             r"test/harness\.py:\d+: a password or a key as a literal"),
        Need("a file that holds a secret", add("src/device.pem", "none\n"), r"src/device\.pem: the file is one that holds a secret"),
    ],
    ["It knows the forms of FORMS alone. A secret with no form of its own, as 32 octets in hex, is no match.",
     "It reads the files of this commit. GitHub scans the history, and stops a push that has a token of a service.",
     "A key that a document published is in test/vectors and in the suites, and it is no secret."])

LOOP = """
embed_u32 idemip_planted(embed_u32 n);
embed_u32 idemip_planted(embed_u32 n)
{
    embed_u32 sum = 0u;
    %s
    {
        sum += n;%s
    }
    return sum;
}
"""


def loop(head, more=""):
    return add("src/checksum.c", LOOP % (head, more))


WCET = Gate(
    ["tools/dev_env/wcet.py", "--check"], ["tools/dev_env/wcet.py", "tools/dev_env/wcet_code.py", "tools/dev_env/wcet_length.py", "tools/dev_env/wcet_arms.py",
                                          "tools/dev_env/wcet_spans.py"],
    [
        Need("a loop with no ceiling", loop("while (sum < n)"), r"src/checksum\.c:\d+ idemip_planted: a loop with no ceiling"),
        Need("a loop that ends at a NONE value", loop("for (embed_u32 i = 0u; i != IDEMIP_PLANTED_NONE; i++)"), r"idemip_planted: a loop with no ceiling"),
        Need("a loop whose body changes its counter", loop("for (embed_u32 i = 0u; i < 4u; i++)", "\n        i -= sum;"),
             r"idemip_planted: a loop with no ceiling"),
        Need("a loop that changed its head", swap("src/arp/arp_table.c", "i < (embed_u8)IDEMIP_ARP_ENTRIES", "i < arp_rows()"),
             r"src/arp/arp_table\.c:\d+ \w+: a loop with no ceiling"),
        Need("a line of the register with no loop", add("tools/dev_env/wcet_loops.txt", "\n[src/checksum.c]\ngone | while one | constant | 3 | why\n"),
             r"src/checksum\.c: gone has no such loop"),
        Need("a line of the register for a loop whose head has the ceiling",
             lambda tree: (loop("for (embed_u32 i = 0u; i < 4u; i++)")(tree),
                           add("tools/dev_env/wcet_loops.txt", "\n[src/checksum.c]\nidemip_planted | for embed_u32 i = 0u; i < 4u; i++ | constant | 9 | why\n")(tree)),
             r"idemip_planted has its ceiling in its head"),
        Need("a class that is none", swap("tools/dev_env/wcet_loops.txt", " | caller | ", " | often | "), r"wcet_loops\.txt:\d+: not a function"),
        Need("a loop that no define bounds, and no reason", add("tools/dev_env/wcet_loops.txt", "\n[src/checksum.c]\ngone | while one | packet | 3\n"),
             r"needs its reason"),
        Need("a define that is not there", everywhere("tools/dev_env/wcet_loops.txt", "| IDEMIP_DNS_ADDRESSES", "| IDEMIP_DNS_NOTHING"),
             r"IDEMIP_DNS_NOTHING has no value"),
        Need("two ceilings for two loops with one head", swap("tools/dev_env/wcet_loops.txt", "| IDEMIP_DNS_ADDRESSES", "| IDEMIP_DNS_ENTRIES"),
             r"out_rank4 has two loops with one head and two ceilings"),
        Need("a function that calls itself", swap("src/checksum.c", "cksum_accum(const ChecksumCtx *c)\n{", "cksum_accum(const ChecksumCtx *c)\n{\n    (void)cksum_accum(c);"),
             r"a function calls itself: .*cksum_accum > cksum_accum"),
        Need("a length of a stream with no ceiling", swap("src/sha256.c", "sha256_run(state, msg, blocks);", "sha256_run(state, msg, blocks >> 1);"),
             r"src/sha256\.c:\d+ sha256_whole: the length that sha256_run gets has no ceiling: blocks >> 1"),
        Need("a stream with no chunk", swap("tools/dev_env/wcet_loops.txt", "idemip_sha256_take | stream | ", "# "),
             r"idemip_sha256_take takes a text of any length, and it has no line with `stream`"),
        Need("a line of the register for a length that no call gives",
             add("tools/dev_env/wcet_loops.txt", "\n[src/checksum.c]\nidemip_cksum | size gone len | constant | 3 | why\n"),
             r"src/checksum\.c: idemip_cksum has no such loop: size gone len"),
        Need("an object whose size nobody measured", swap("src/arp/arp_table.c", "void idemip_arp_find(embed_u8 *work)\n{",
                                                         "void idemip_arp_find(embed_u8 *work)\n{\n    mmgr_buf_zero(work, EMBED_SIZEOF(ArpIo));"),
             r"src/arp/arp_table\.c:\d+ idemip_arp_find: tools/dev_env/wcet_sizes\.tsv has no size of EMBED_SIZEOF\(ArpIo\)"),
        Need("a limit for a function that nothing reaches", swap("tools/dev_env/wcet_loops.txt", "ndp_router_advert | most ndp_test |", "ndp_router_advert | most ndp_gone |"),
             r"src/nd/ndp\.c: ndp_router_advert has no such loop: most ndp_gone"),
        Need("turns in common of loops that are not there", swap("tools/dev_env/wcet_loops.txt", "out_run | share | define | IDEMIP_OUTPUT_BYTES / 8 ",
                                                                  "out_run | share | define | IDEMIP_OUTPUT_BYTES / 9 "),
             r"src/core/output\.c: out_run reaches no loop with the ceiling that it shares"),
        Need("a size that changed", swap("src/idemip_config.h", "#define IDEMIP_ARP_ENTRIES 10u", "#define IDEMIP_ARP_ENTRIES 11u"),
             r"docs/wcet\.tsv is not what src/ gives"),
        Need("a call that src/ has and the table has not", swap("src/arp/arp_table.c", "void idemip_arp_find(embed_u8 *work)\n{",
                                                                 "void idemip_arp_find(embed_u8 *work)\n{\n    idemip_arp_tick(work);"),
             r"docs/wcet\.tsv is not what src/ gives"),
        Need("a function that goes to a macro by its name", swap("src/arp/arp_table.c", "void idemip_arp_find(embed_u8 *work)\n{",
                                                                 "void idemip_arp_find(embed_u8 *work)\n{\n    EMBED_CALL(idemip_arp_tick, ArpCfg, .x = 1);"),
             r"docs/wcet\.tsv is not what src/ gives"),
        Need("a table of the document that a person changed", swap("docs/wcet.md", "| `ArpTable.find` |", "| `ArpTable.found` |"),
             r"docs/wcet\.md is not what src/ gives"),
        Need("a document with no marks", swap("docs/wcet.md", "<!-- begin: entries -->", ""), r"the marks of the generated part are not there"),
    ],
    ["It reads the text of the code, with each feature on and with no accelerator. Of the arms of an if, the larger one counts, term by term.",
     "That a ceiling is true is a claim. `harness.py wcet turns` tests it over the suites and the corpora, and it is no proof.",
     "It has a model of the span functions of MMgr and not their source. `test/wcet/spans.c` tests the model, over each size up to 1100.",
     "The bound of the stack is for a message of IDEMIP_MESSAGE_BYTES at most. An application that gives a longer one has a larger bound.",
     "The times of the TSV are of one machine, and this check does not measure."],
    ("against", "times_of", "read_tsv", "machine_of", "product", "plus", "graph", "reach_of", "chunks_of", "slower"))

GATES = collections.OrderedDict([("wcet", WCET), ("guards", GUARDS), ("deadstate", DEADSTATE), ("counters", COUNTERS), ("entries", ENTRIES),
                                 ("suites", SUITES), ("quotations", QUOTATIONS), ("marks", MARKS),
                                 ("tables", TABLES), ("sources", SOURCES), ("secrets", SECRETS), ("regress", REGRESS)])


# --- the proof ------------------------------------------------------------------------


def run(tree, gate, timeout=300):
    done = subprocess.run([sys.executable] + gate.command, cwd=tree, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=timeout, env=dict(os.environ, PYTHONUTF8="1"))
    return done.returncode, done.stdout.decode("utf-8", "replace").replace("\r\n", "\n")


class Copies:
    """Copies of the tree. A defect goes into one of them, and the copy is then as it was."""

    def __init__(self, base):
        self.base = base
        self.local = threading.local()
        self.lock = threading.Lock()
        self.count = 0
        first = os.path.join(base, "first")
        for part in PARTS:
            old, new = os.path.join(ROOT, part), os.path.join(first, part)
            if os.path.isdir(old):
                shutil.copytree(old, new, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                os.makedirs(os.path.dirname(new), exist_ok=True)
                shutil.copyfile(old, new)
        self.first = first
        self.git(first, "init", "-q")
        self.git(first, "add", "-A", "-f")
        self.whole = self.git(first, "write-tree").strip()

    @staticmethod
    def git(tree, *words):
        done = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "gc.auto=0"] + list(words), cwd=tree, check=True,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return done.stdout.decode("utf-8", "replace")

    def mine(self):
        if not hasattr(self.local, "tree"):
            with self.lock:
                self.count += 1
                name = os.path.join(self.base, "copy%d" % self.count)
            shutil.copytree(self.first, name)
            self.local.tree = name
        return self.local.tree

    def back(self, tree):
        self.git(tree, "read-tree", self.whole)
        self.git(tree, "checkout-index", "-a", "-f")
        self.git(tree, "clean", "-fdqx")


def meets(tree, copies, gate, need):
    """What is wrong where the gate does not find the defect of @p need, or nothing."""
    try:
        need.plant(tree)
        code, text = run(tree, gate)
    finally:
        copies.back(tree)
    if code == 0:
        return "the gate passes"
    if not re.search(need.says, text):
        return "the gate fails, and it does not say %s:\n%s" % (need.says, "\n".join(text.splitlines()[-6:]))
    return ""


def emptied(source, name):
    """The source of a gate in which one function has no body."""
    lines = source.split("\n")
    for node in ast.parse(source).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            first, last = node.body[0].lineno, node.body[-1].end_lineno
            return "\n".join(lines[: first - 1] + ["    return None"] + lines[last:])
    raise KeyError(name)


def used_by_main(source, entry):
    """The functions that the gate runs, from its entry function."""
    bodies = {node.name: {one.id for one in ast.walk(node) if isinstance(one, ast.Name)}
              for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}
    seen, ahead = set(), [entry]
    while ahead:
        name = ahead.pop()
        if name in bodies and name not in seen:
            seen.add(name)
            ahead += sorted(bodies[name])
    return sorted(seen - {entry})


ENTRY = {"suites": "cmd_suites", "quotations": "cmd_audit"}


def idle(tree, copies, name, gate, function):
    """What is wrong where a gate with one empty function passes the tree and still meets each requirement, or nothing."""
    path = gate.files[0]
    empty = emptied(read(tree, path), function)
    try:
        write(tree, path, empty)
        if run(tree, gate)[0] != 0:
            return ""
    finally:
        copies.back(tree)
    for need in gate.needs:
        try:
            need.plant(tree)
            write(tree, path, empty)
            code, text = run(tree, gate)
        finally:
            copies.back(tree)
        if code == 0 or not re.search(need.says, text):
            return ""
    return "%s: %s is empty, and each requirement is met" % (name, function)


def nothing_to_read(tree, copies, gate):
    try:
        for part in ("src", "test/unit", "test/integration", "test/vectors"):
            shutil.rmtree(path_of(tree, part))
            os.makedirs(path_of(tree, part))
        for name in ("src/core/stats.h", "src/idemip.h"):
            write(tree, name, "\n")
        code, _ = run(tree, gate)
    finally:
        copies.back(tree)
    return "" if code != 0 else "the gate passes a tree in which there is nothing to read"


def commands():
    """Each Python program that a workflow or `harness.py check` runs."""
    out = set()
    folder = os.path.join(ROOT, ".github", "workflows")
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), encoding="utf-8") as handle:
            out.update(re.findall(r"python3? ((?:test|tools)/[\w/]+\.py)", handle.read()))
    sys.path.insert(0, os.path.join(ROOT, "test"))
    import harness_build
    out.update(words[0] for _, words in harness_build.CHECKS)
    return out


def no_entry():
    here = {gate.command[0] for gate in GATES.values()} | set(ELSEWHERE)
    return ["%s: a workflow or `harness.py check` runs it, and it has no proof" % one for one in sorted(commands() - here)] + [
        "%s: nothing runs it" % one for one in sorted(here - commands())]


def sweep_front_door():
    """Each header with a namespace out of src/idemip.h in turn."""
    sys.path.insert(0, os.path.join(ROOT, "tools", "dev_env"))
    import guards
    guards.ROOT = ROOT
    whole = {rel: guards.read(rel) for rel in guards.headers()}
    exporters = [rel for rel, text in whole.items() if guards.TABLE.search(text)]
    here = sum(len(re.findall(r"^EMBED_TABLE_STORAGE \w+Ns ", text, re.M)) for text in whole.values())
    seen = sum(len(guards.TABLE.findall(text)) for text in whole.values())
    bad = [] if here == seen else ["guards reads %d of the %d namespace tables" % (seen, here)]
    empty = [rel for rel, text in whole.items() for body, tag in guards.STRUCT.findall(text) if not guards.MEMBER.findall(body)]
    bad += ["guards reads no member of a namespace of %s" % rel for rel in empty]
    old = guards.read
    for gone in exporters:
        guards.read = lambda rel, gone=gone: re.sub(r'#\s*include\s+"%s"' % re.escape(gone), "", whole.get(rel) or old(rel))
        with open(os.devnull, "w") as null:
            out, sys.stdout = sys.stdout, null
            try:
                found = guards.check_front_door(exporters)
            finally:
                sys.stdout = out
        if not found:
            bad.append("guards does not miss %s" % gone)
    guards.read = old
    return len(exporters), bad


def sweep_counters():
    """Each counter with no code that names it, in turn."""
    sys.path.insert(0, os.path.join(ROOT, "tools", "dev_env"))
    import counters
    counters.ROOT = ROOT
    live = counters.written() & counters.declared()
    bad = []
    old = counters.written
    for gone in sorted(live):
        counters.written = lambda gone=gone: live - {gone}
        with open(os.devnull, "w") as null:
            out, sys.stdout = sys.stdout, null
            try:
                code = counters.main()
            finally:
                sys.stdout = out
        if code == 0:
            bad.append("counters does not miss %s" % gone)
    counters.written = old
    return len(live), bad


def prove(only):
    chosen = {name: gate for name, gate in GATES.items() if not only or name in only}
    bad = [] if only else no_entry()
    with tempfile.TemporaryDirectory(prefix="tools_test") as base, concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        copies = Copies(base)

        def clean(name):
            tree = copies.mine()
            try:
                code, text = run(tree, chosen[name])
            finally:
                copies.back(tree)  # a gate can write files, and the next one must not read them
            return "" if code == 0 else "%s: it fails with no defect:\n%s" % (name, "\n".join(text.splitlines()[-8:]))

        bad += [one for one in pool.map(clean, chosen) if one]
        jobs = []
        for name, gate in chosen.items():
            for need in gate.needs:
                jobs.append((name + ": " + need.text, lambda gate=gate, need=need: meets(copies.mine(), copies, gate, need)))
            jobs.append((name + ": an empty tree", lambda gate=gate: nothing_to_read(copies.mine(), copies, gate)))
            source = read(copies.first, gate.files[0])
            for function in sorted(set(used_by_main(source, ENTRY.get(name, "main"))) - set(gate.elsewhere)):
                jobs.append((name + ": " + function, lambda name=name, gate=gate, function=function: idle(copies.mine(), copies, name, gate, function)))
        said = list(pool.map(lambda job: (job[0], job[1]()), jobs)) if not bad else []
        bad += ["%s: %s" % one for one in said if one[1]]
    if not only:
        for title, (count, wrong) in (("front door", sweep_front_door()), ("counters", sweep_counters())):
            print("%-12s %d places" % (title, count))
            bad += wrong
    needs = sum(len(gate.needs) for gate in chosen.values())
    print("%d gates, %d requirements, %d proofs, %d failures" % (len(chosen), needs, len(jobs), len(bad)))
    print("\n".join(bad))
    return 1 if bad else 0


def show():
    for name, gate in GATES.items():
        print("%s   python %s" % (name, " ".join(gate.command)))
        print("  It finds:")
        for need in gate.needs:
            print("    - " + need.text)
        print("  It does not see:")
        for limit in gate.limits:
            print("    - " + limit)
        print("")
    for name, where in ELSEWHERE.items():
        print("%s: the proof is in %s" % (name, where) if where.startswith("test/") else "%s: %s" % (name, where))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--only", action="append", choices=list(GATES))
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    return show() if args.list else prove(args.only)


if __name__ == "__main__":
    sys.exit(main())
