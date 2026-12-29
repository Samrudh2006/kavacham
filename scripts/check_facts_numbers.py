#!/usr/bin/env python3
"""The numbers in FACTS.md match the run they claim to document.

FACTS.md is the file a stranger executes: a stale figure there does not just look wrong, it
breaks the reproduction and makes every other checked number on the page suspect. So this reads
the figures out of the file and compares them with results/measurement.json, the run FACTS.md
names. A figure that disagrees fails the build.
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    facts = open(os.path.join(ROOT, "FACTS.md"), encoding="utf-8").read()
    m = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    grades = m["grades"]
    answered = sum(grades.values())

    checks = []
    m1 = re.search(r"A\+ (\d+), A (\d+), B (\d+), C (\d+) over the (\d+) hosts that answered", facts)
    if not m1:
        print("facts: the grade distribution line is missing or reshaped", file=sys.stderr)
        return 1
    checks.append(("A+ count", int(m1.group(1)), grades.get("A+", 0)))
    checks.append(("A count", int(m1.group(2)), grades.get("A", 0)))
    checks.append(("B count", int(m1.group(3)), grades.get("B", 0)))
    checks.append(("C count", int(m1.group(4)), grades.get("C", 0)))
    checks.append(("hosts answered", int(m1.group(5)), answered))

    m2 = re.search(r"(\d+) findings across (\d+) hosts", facts)
    if not m2:
        print("facts: the findings line is missing or reshaped", file=sys.stderr)
        return 1
    checks.append(("findings", int(m2.group(1)), m["findings"]))
    checks.append(("hosts with findings", int(m2.group(2)), m["hosts_with_findings"]))

    for check, fired in m["by_check"].items():
        row = re.search(r"\|\s*`%s`\s*\|\s*(\d+) hosts?\s*\|" % re.escape(check), facts)
        if row:
            checks.append(("hosts firing %s" % check, int(row.group(1)), fired))

    problems = [(name, stated, actual) for name, stated, actual in checks if stated != actual]
    if problems:
        for name, stated, actual in problems:
            print("facts: %s says %d, the run says %d" % (name, stated, actual), file=sys.stderr)
        return 1
    print("facts: %d figure(s) examined, every one matches results/measurement.json" % len(checks))
    return 0


if __name__ == "__main__":
    sys.exit(main())
