#!/usr/bin/env python3
"""The checkout is byte-exact, so every comparison here is a content comparison.

`.gitattributes` carries `* -text`: git writes the blob's bytes on every platform and converts
nothing. That is one decision in one file, instead of a normalising function called from every
guard that compares a file on disk with a file in a commit - and it cannot be forgotten by the
next guard someone writes. vajra settled this after its Windows job was red on every commit.

Two halves, both required:
  a checkout with `* text` (or no `.gitattributes` at all) would convert on Windows, and every
  byte comparison in this repository would then be comparing a converted copy;
  a tracked text file holding CRLF would mean the repository itself carries the difference.

This reads git when git can answer and walks the tree when it cannot, because the mutation harness
runs guards on a copy that has no `.git`, and a guard that examined nothing there would be a case
that proves nothing.

    python3 scripts/check_checkout_bytes.py
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIRED = "* -text"


def tracked_files() -> list:
    """The tracked files, or every file under ROOT when there is no repository to ask."""
    result = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    if result.returncode == 0 and result.stdout.strip():
        return [line for line in result.stdout.splitlines() if line.strip()]
    found = []
    for folder, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
        for name in names:
            found.append(os.path.relpath(os.path.join(folder, name), ROOT).replace(os.sep, "/"))
    return sorted(found)


def text_bytes(data: bytes) -> bool:
    """True when this is a text file: no NUL in the first 8 KiB and it decodes as UTF-8."""
    if b"\x00" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def main() -> int:
    problems = []
    path = os.path.join(ROOT, ".gitattributes")
    if not os.path.exists(path):
        problems.append(".gitattributes is missing, so a Windows checkout converts line endings "
                        "and every byte comparison here compares a converted copy")
    else:
        with open(path, encoding="utf-8") as handle:
            rules = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
        if REQUIRED not in rules:
            problems.append(".gitattributes does not carry %r; it carries %s. Without it git "
                            "converts line endings on a Windows checkout"
                            % (REQUIRED, ", ".join(rules) or "nothing"))

    checked = 0
    for rel in tracked_files():
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            continue
        with open(full, "rb") as handle:
            data = handle.read()
        if not text_bytes(data):
            continue          # a binary is compared as it will be downloaded, never normalised
        checked += 1
        if b"\r\n" in data:
            problems.append("%s holds CRLF in the repository, so the bytes git stores are not the "
                            "bytes a reader's tools expect" % rel)

    if not checked:
        print("EXAMINED NOTHING: no text file was read, so a clean result here would mean nothing",
              file=sys.stderr)
        return 3
    if problems:
        for problem in problems:
            print("FAIL %s" % problem, file=sys.stderr)
        print("%d tracked text file(s) read, %d problem(s)" % (checked, len(problems)),
              file=sys.stderr)
        return 1
    print("checkout bytes: %d tracked text file(s), none with a CRLF; .gitattributes carries %r"
          % (checked, REQUIRED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
