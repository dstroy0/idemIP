#!/usr/bin/env python3
# idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""No file of the tree has a secret: a private key, a token of a service, a password, or a file that holds one.

NIST IR 8397 sec 2.4 asks for this review. A secret in a public tree is not a secret, and its removal does not help, because
the history keeps it. So this fails before a push.

    python tools/dev_env/secrets_scan.py

It reads each file that git has or would add. The known answers of test/vectors and of the suites are keys that a document
published. They are in hex, and this looks for the forms that a person or a service makes.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The form of each one, and what it is. A pattern needs the body of a secret, so a text about the form is no match.
FORMS = (
    (r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----\s+(?:[\w-]+: [^\n]*\n\s*)*[A-Za-z0-9+/=]{16,}", "a private key"),
    (r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b", "a token of GitHub"),
    (r"\bsq[upa]_[0-9a-f]{40}\b", "a token of SonarQube"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "a key of AWS"),
    (r"\bAIza[0-9A-Za-z_-]{35}\b", "a key of Google"),
    (r"\bxox[abeoprs]-[0-9A-Za-z-]{20,}\b", "a token of Slack"),
    (r"\b(?:npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,})\b", "a token of a package index"),
    (r"\bey[A-Za-z0-9_-]{16,}\.ey[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", "a JSON Web Token"),
    (r"\b[a-z][a-z0-9+.-]*://[^\s/:@\"'<>{}$%]+:[^\s/:@\"'<>{}$%]{4,}@", "a password in an address"),
    (r"(?i)\b[a-z_]*(?:password|passwd|secret_key|api_?key|auth_?token|access_?token)\b[\"']?\s*[:=]\s*[\"'][^\"'\s{}$%<>]{8,}[\"']",
     "a password or a key as a literal"),
)
RULES = [(re.compile(form), what) for form, what in FORMS]
HOLDERS = re.compile(r"(?:^|/)(?:\.env(?:\..+)?|\.netrc|\.npmrc|\.pypirc|id_(?:rsa|dsa|ecdsa|ed25519)|credentials(?:\.json)?|"
                     r"[^/]+\.(?:pem|p12|pfx|jks|keystore|kdbx|ppk))$")


def files():
    """Each file that git has, and each new one that it does not ignore."""
    done = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, stdout=subprocess.PIPE, check=True)
    names = sorted(set(done.stdout.decode("utf-8").split("\0")) - {""})
    return [name for name in names if os.path.isfile(os.path.join(ROOT, name))]


def found_in(name, text):
    """What is wrong with one file, with its line and never with the secret."""
    out = ["%s: the file is one that holds a secret" % name] if HOLDERS.search(name) else []
    for rule, what in RULES:
        for match in rule.finditer(text):
            out.append("%s:%d: %s" % (name, text.count("\n", 0, match.start()) + 1, what))
    return out


def main():
    names, out = files(), []
    for name in names:
        with open(os.path.join(ROOT, name), encoding="utf-8", errors="replace") as handle:
            out += found_in(name, handle.read())
    if not any(name.startswith("src/") and name.endswith(".c") for name in names):
        out.append("there is no source to read")
    for one in out:
        print(one)
    print("%d files, %d secrets" % (len(names), len(out)))
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
