# idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""One defect for each query of CodeQL that can find a fault in the tools of this tree. Nothing runs this file.

test/analyzers/codeql.py gives it to the analyzer, which must report each line with a `finds:` mark and no other line. Each
defect has the right form of the same code next to it.
"""
import re
import socket
import tempfile


def scratch():
    return tempfile.mktemp()  # finds: py/insecure-temporary-file


def scratch_right():
    return tempfile.mkstemp()


def listens():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 4433))  # finds: py/bind-socket-all-network-interfaces
    return server


def listens_right():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 4433))
    return server


def is_name(text):
    return re.match(r"^(\w+\s?)*$", text)  # finds: py/redos


def is_name_right(text):
    return re.match(r"^\w+(\s\w+)*$", text)


def is_letter(text):
    return re.match(r"^[A-z]$", text)  # finds: py/overly-large-range


def is_letter_right(text):
    return re.match(r"^[A-Za-z]$", text)
