#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Make the text of each NIST document from its PDF: one margin, no page number, no running title, plain punctuation.

docs/learn/NIST/README.md has the address and the hash of each PDF. pdftotext of Poppler reads it.

    python tools/dev_env/nisttext.py build/nist/NIST.FIPS.197-upd1.pdf docs/learn/NIST/fips197.txt
"""
import collections
import re
import subprocess
import sys
import unicodedata

SAME = {"\u2013": "-", "\u2014": "-", "\u2212": "-", "\u2010": "-", "\u2011": "-", "\u00a0": " ", "\ufb01": "fi", "\ufb02": "fl", "\u00ad": "", "\ufb00": "ff", "\ufb03": "ffi"}


def text_of(path):
    raw = subprocess.run(["pdftotext", "-enc", "UTF-8", "-raw", path, "-"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    # This pdftotext writes a letter over U+FFFF as two surrogates. A letter of mathematics becomes the plain letter.
    whole = raw.decode("utf-8", "surrogatepass").encode("utf-16", "surrogatepass").decode("utf-16", "replace").replace("\r\n", "\n")
    whole = "".join(unicodedata.normalize("NFKC", c) if 0x1D400 <= ord(c) <= 0x1D7FF else c for c in whole)
    for old, new in SAME.items():
        whole = whole.replace(old, new)
    pages = whole.split("\f")
    # A running title is the first or the last line of many pages.
    seen = collections.Counter()
    for page in pages:
        lines = [re.sub(r"\s+", " ", l.strip()) for l in page.split("\n") if l.strip()]
        for line in set(lines[:5] + lines[-5:]):
            seen[re.sub(r"\d+", "#", line)] += 1
    running = {line for line, count in seen.items() if count >= max(4, len(pages) // 5)}
    out = []
    for page in pages:
        lines = [l.rstrip() for l in page.split("\n")]
        full = [i for i, l in enumerate(lines) if l.strip()]
        drop = set()
        for i in full[:5] + full[-5:]:
            bare = re.sub(r"\s+", " ", lines[i].strip())
            if re.sub(r"\d+", "#", bare) in running or re.fullmatch(r"\d{1,3}|[ivxl]{1,6}", bare):
                drop.add(i)
        kept = [l for i, l in enumerate(lines) if i not in drop]
        margin = min((len(l) - len(l.lstrip()) for l in kept if l.strip()), default=0)
        out.append("\n".join(l[margin:] for l in kept).strip("\n"))
    whole = "\n\n".join(p for p in out if p)
    return re.sub(r"\n{3,}", "\n\n", whole) + "\n"


if __name__ == "__main__":
    for path, target in zip(sys.argv[1::2], sys.argv[2::2]):
        with open(target, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text_of(path))
