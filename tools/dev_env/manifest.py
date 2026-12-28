#!/usr/bin/env python3
# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The manifest of the tree: the SHA-256 of each file, and the signature of that list.

    python tools/dev_env/manifest.py --write      the hook runs this: the manifest of the next commit, and its signature
    python tools/dev_env/manifest.py --check      CI runs this: the tree is the one of the manifest, and the signature is good
    python tools/dev_env/manifest.py --of DIR     DIR/manifest.tsv for a directory of evidence, with no signature

A line has the SHA-256, the count of the octets and the path, with a tab between them. A line that starts with # has a
submodule and its commit. The manifest does not have itself and its signature. An auditor needs no program of this tree:

    gpg --verify manifest.tsv.asc manifest.tsv
    grep -v '^#' manifest.tsv | cut -f1,3 | sed 's/\\t/  /' | sha256sum -c --quiet

--write reads the index of git, which is the content of the next commit, and not the working files. Turn the hook on one time
in each clone: git config core.hooksPath .githooks
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NAME = "manifest.tsv"
SIGNATURE = NAME + ".asc"
KEY = "docs/signing-key.asc"
FINGERPRINT = "4F5C90B61FAAD427F7DCB150E603975E472D00FE"


def run(command, root, **more):
    return subprocess.run(command, cwd=root, stdin=more.pop("stdin", subprocess.DEVNULL), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, **more)


def for_gpg(path):
    """A path as gpg takes it. The gpg of Git for Windows takes no path with a drive."""
    if os.name != "nt" or shutil.which("cygpath") is None:
        return path
    return subprocess.run(["cygpath", "-u", path], stdout=subprocess.PIPE, check=True).stdout.decode("utf-8").strip()


def index(root):
    """Each path of the index: its mode and its object."""
    done = run(["git", "ls-files", "-s", "-z"], root)
    if done.returncode != 0:
        raise SystemExit("no index: " + done.stderr.decode("utf-8", "replace"))
    out = {}
    for row in done.stdout.decode("utf-8").split("\0"):
        if row:
            head, path = row.split("\t", 1)
            mode, name, _stage = head.split(" ")
            out[path] = (mode, name)
    return out


def blobs(root, names):
    """The octets of each object, from one process of git."""
    done = subprocess.run(["git", "cat-file", "--batch"], cwd=root, input=("\n".join(names) + "\n").encode(), stdout=subprocess.PIPE, check=True)
    out, at = {}, 0
    for name in names:
        end = done.stdout.index(b"\n", at)
        size = int(done.stdout[at:end].split(b" ")[2])
        out[name] = done.stdout[end + 1:end + 1 + size]
        at = end + 1 + size + 1
    return out


def line(path, octets):
    return "%s\t%d\t%s" % (hashlib.sha256(octets).hexdigest(), len(octets), path)


def of_index(root):
    """The manifest of the next commit."""
    rows = {path: one for path, one in index(root).items() if path not in (NAME, SIGNATURE)}
    held = blobs(root, sorted({name for mode, name in rows.values() if mode != "160000"}))
    out = ["# %s\t%s" % (path, name) for path, (mode, name) in sorted(rows.items()) if mode == "160000"]
    return "\n".join(out + [line(path, held[name]) for path, (mode, name) in sorted(rows.items()) if mode != "160000"]) + "\n"


def of_directory(top):
    """The manifest of a directory, with the paths from that directory."""
    out = []
    for folder, _folders, files in os.walk(top):
        for name in files:
            path = os.path.relpath(os.path.join(folder, name), top).replace(os.sep, "/")
            if path != NAME:
                with open(os.path.join(top, path), "rb") as handle:
                    out.append((path, line(path, handle.read())))
    if not out:
        raise SystemExit("%s has no file" % top)
    return "\n".join(row for _path, row in sorted(out)) + "\n"


def write(root, key):
    with open(os.path.join(root, NAME), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(of_index(root))
    # The time of the signature is in it, so the old one goes away first.
    signed = run(["gpg", "--batch", "--yes", "--local-user", key, "--armor", "--detach-sign", "--output", SIGNATURE, NAME], root)
    if signed.returncode != 0:
        raise SystemExit("no signature: " + signed.stderr.decode("utf-8", "replace"))
    added = run(["git", "add", "--", NAME, SIGNATURE], root)
    if added.returncode != 0:
        raise SystemExit("git does not take the manifest: " + added.stderr.decode("utf-8", "replace"))


def signature_fault(root, fingerprint):
    """What is wrong with the signature, or None. The key ring has the key of the tree alone."""
    for name in (SIGNATURE, KEY):
        if not os.path.isfile(os.path.join(root, name)):
            return "%s: not in the tree" % name
    with tempfile.TemporaryDirectory(prefix="keys-") as ring:
        os.chmod(ring, 0o700)
        base = ["gpg", "--homedir", for_gpg(ring), "--batch", "--status-fd", "1"]
        if run(base + ["--import", KEY], root).returncode != 0:
            return "%s: gpg does not take the key" % KEY
        done = run(base + ["--verify", SIGNATURE, NAME], root)
        run(["gpgconf", "--homedir", for_gpg(ring), "--kill", "all"], root)
    good = [row.split() for row in done.stdout.decode("utf-8", "replace").splitlines() if row.startswith("[GNUPG:] VALIDSIG ")]
    if done.returncode != 0 or not good:
        return "%s: the signature is not good" % SIGNATURE
    return None if good[0][-1] == fingerprint else "%s: the signature is of a different key, %s" % (SIGNATURE, good[0][-1])


def check(root, fingerprint):
    """Each fault of the tree against its manifest."""
    if not os.path.isfile(os.path.join(root, NAME)):
        return ["%s: not in the tree" % NAME]
    with open(os.path.join(root, NAME), encoding="utf-8", newline="") as handle:
        told = [row for row in handle.read().split("\n") if row]
    out, want = [], {}
    for row in told:
        path = row.split("\t")[0][2:] if row.startswith("# ") else row.split("\t")[-1]
        want[path] = row
    rows = {path: one for path, one in index(root).items() if path not in (NAME, SIGNATURE)}
    for path in sorted(set(rows) - set(want)):
        out.append("%s: the manifest does not have it" % path)
    for path in sorted(set(want) - set(rows)):
        out.append("%s: the manifest has it, and the tree does not" % path)
    for path in sorted(set(want) & set(rows)):
        mode, name = rows[path]
        if mode == "160000":
            same = want[path] == "# %s\t%s" % (path, name)
        else:
            try:
                with open(os.path.join(root, path), "rb") as handle:
                    same = want[path] == line(path, handle.read())
            except OSError:
                same = False
        if not same:
            out.append("%s: not the file of the manifest" % path)
    fault = signature_fault(root, fingerprint)
    return out + ([fault] if fault else [])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--write", action="store_true")
    what.add_argument("--check", action="store_true")
    what.add_argument("--of", metavar="DIR")
    p.add_argument("--root", default=ROOT)
    p.add_argument("--key", default=FINGERPRINT, help="the fingerprint of the key that signs")
    a = p.parse_args(argv)
    if a.of:
        text = of_directory(a.of)
        with open(os.path.join(a.of, NAME), "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        return 0
    if a.write:
        write(a.root, a.key)
        return 0
    faults = check(a.root, a.key)
    for one in faults:
        print(one)
    print("%d fault(s) in the manifest" % len(faults) if faults else "the tree is the one of the manifest, and the signature is good")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
