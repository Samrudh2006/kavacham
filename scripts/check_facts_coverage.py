#!/usr/bin/env python3
"""Every figure line in FACTS.md has a row saying who checks it, or says plainly that nobody does.

Two directions, both enforced:
  a line of FACTS.md that states a figure with no row in docs/facts-coverage.json fails;
  a row whose line is no longer in FACTS.md fails, so the table cannot drift behind the file.
A row marked recorded must name a file in results/ that exists; a row marked reproducible must
name a script that exists. Anything else must say unchecked - which is a real answer, and the
summary prints how many lines are in each state so a later pass cannot round it up to "verified".
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FACTS = os.path.join(ROOT, "FACTS.md")
COVER = os.path.join(ROOT, "docs", "facts-coverage.json")


def figures_in(text):
    t = re.sub(r"`[^`]*`", " ", text)                     # commands, identifiers, versions
    t = re.sub(r"20\d\d-\d\d-\d\d(T[\d:]+Z)?", " ", t)     # dates
    t = re.sub(r"\bTLSv?1\.[0-3]\b", " ", t)               # protocol versions
    t = re.sub(r"^\s*\d+\.\s", "", t)                      # numbered list markers
    t = re.sub(r"\b3DES\b|\bRC4\b|\bHTTP/[23]\b|\bSHA-?1\b|\bOCSP\b", " ", t)
    return re.findall(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?![\w])", t)


def figure_lines():
    out = []
    for line in open(FACTS, encoding="utf-8").read().split("\n"):
        s = line.strip()
        if not s or s.startswith(("#", "|", "```")):
            continue
        if figures_in(s):
            out.append(s)
    return out


def main() -> int:
    lines = figure_lines()
    doc = json.load(open(COVER, encoding="utf-8"))
    rows = doc["rows"]
    by_line = {r["line"][:180]: r for r in rows}
    problems = []

    for line in lines:
        if line[:180] not in by_line:
            problems.append("FACTS.md states a figure with no coverage row: %r" % line[:90])

    known = {l[:180] for l in lines}
    for r in rows:
        if r["line"][:180] not in known:
            problems.append("coverage row points at a line that is no longer in FACTS.md: %r" % r["line"][:90])
            continue
        status = r.get("status")
        if status == "recorded":
            f = r.get("covered_by") or ""
            if not f or not os.path.exists(os.path.join(ROOT, f)):
                problems.append("recorded row names no file that exists: %r" % r["line"][:70])
        elif status == "reproducible":
            s = r.get("covered_by") or ""
            if not s or not os.path.exists(os.path.join(ROOT, s)):
                problems.append("reproducible row names no script that exists: %r" % r["line"][:70])
        elif status != "unchecked":
            problems.append("row has no valid status: %r" % r["line"][:70])

    if problems:
        for p in problems:
            print("facts coverage: " + p, file=sys.stderr)
        return 1

    counts = {"reproducible": 0, "recorded": 0, "unchecked": 0}
    groups = {"reproducible-unwired": 0, "recorded-live": 0}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
        if r["status"] == "unchecked":
            groups[r.get("group", "recorded-live")] = groups.get(r.get("group", "recorded-live"), 0) + 1
    print(
        "facts coverage: %d figure line(s) in FACTS.md, %d row(s) - %d checked by a command here, "
        "%d recorded in a committed run, %d unchecked (%d reproducible but not wired, %d recorded or live)"
        % (len(lines), len(rows), counts["reproducible"], counts["recorded"], counts["unchecked"],
           groups["reproducible-unwired"], groups["recorded-live"])
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
