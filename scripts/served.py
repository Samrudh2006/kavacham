#!/usr/bin/env python3
"""The files a reader downloads, from one list both the stamp and its check read.

A page's stamp says which commit the served bytes were built from, so "served" has to mean the
files a reader actually fetches - not a directory. `docs/` in this repository holds the images the
page draws *and* the markdown it documents itself in; treating the whole directory as served would
make every documentation commit demand a fresh stamp, which is how a check earns being ignored.

    python3 scripts/served.py            # the served files at HEAD
"""

from __future__ import annotations

import fnmatch
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIST = os.path.join(ROOT, "scripts", "served.json")


def patterns() -> list:
    with open(LIST, encoding="utf-8") as handle:
        return list(json.load(handle).get("patterns") or [])


def served_files(root: str = ROOT) -> list:
    """Every tracked file matching a served pattern, relative to the repository root."""
    result = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("served: %s is not a git checkout, so the served files cannot be listed"
                         % root)
    patterns_ = patterns()
    # A pattern with no "/" names a file at the repository root, so "*.js" means the scripts the
    # page loads and not scripts/layout_probe.js, which is a probe this repository runs.
    return sorted(path for path in result.stdout.splitlines()
                  if any(fnmatch.fnmatch(path, pattern) if "/" in pattern
                         else ("/" not in path and fnmatch.fnmatch(path, pattern))
                         for pattern in patterns_))


def main() -> int:
    files = served_files()
    if not files:
        print("EXAMINED NOTHING: no served file matched %s" % ", ".join(patterns()),
              file=sys.stderr)
        return 3
    for path in files:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
