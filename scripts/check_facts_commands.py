#!/usr/bin/env python3
"""Run the commands FACTS.md tells a stranger to run, and compare the values they print.

Not a grep: a grep for "18" passes when 18 appears in a timestamp or an unrelated field. Each
command here prints something parseable, and the value is compared with the file the page reads.

Commands whose figure comes from a live host cannot be reproduced to the same number, so they are
skipped by name with the reason and counted in the summary - a check that quietly covers less
than the file does is the fault this whole set of guards exists to prevent.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# command as FACTS.md writes it -> why its number is not compared here
SKIPPED = {
    "python3 controls.py --markdown":
        "prints the table from results/controls.json; the run that produced it is the CI controls "
        "job, which needs a network to reach badssl.com, so comparing here would compare a file "
        "with itself",
    "python3 scripts/render_figures.py --check":
        "exits non-zero when a figure disagrees with its source; it asserts, it does not print a "
        "number to compare, and CI runs it",
}


def run(cmd):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)


def main() -> int:
    measurement = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    compared = []
    problems = []

    # the rubric the page prints, against the rubric the run applied
    r = run([sys.executable, "kavacham.py", "rubric"])
    if r.returncode != 0:
        problems.append("kavacham.py rubric exited %d" % r.returncode)
    else:
        # the command prints the rubric as JSON and then a note; take the JSON object
        printed, _ = json.JSONDecoder().raw_decode(r.stdout.lstrip())
        for check, spec in measurement["rubric"].items():
            if check not in printed:
                problems.append("rubric prints no %s" % check)
            elif printed[check]["points"] != spec["points"]:
                problems.append("rubric prints %s at %s, the run used %s"
                                % (check, printed[check]["points"], spec["points"]))
            else:
                compared.append("rubric points for %s" % check)

    # the version the page's figures were produced by
    r = run([sys.executable, "kavacham.py", "--version"])
    m = re.match(r"kavacham (\S+)", r.stdout.strip())
    if not m:
        problems.append("kavacham.py --version printed %r" % r.stdout.strip()[:60])
    elif m.group(1) != measurement["tool"]["version"]:
        problems.append("version prints %s, the run recorded %s" % (m.group(1), measurement["tool"]["version"]))
    else:
        compared.append("tool version")

    # the regression detector's own cases
    r = run([sys.executable, "measure.py", "--selfcheck"])
    m = re.search(r"(\d+)/(\d+) detector cases pass", r.stdout)
    if not m:
        problems.append("measure.py --selfcheck printed no case count")
    elif m.group(1) != m.group(2):
        problems.append("selfcheck passes %s of %s cases" % (m.group(1), m.group(2)))
    else:
        compared.append("detector cases (%s/%s)" % (m.group(1), m.group(2)))

    if problems:
        for p in problems:
            print("facts commands: " + p, file=sys.stderr)
        return 1
    print("facts commands: %d command(s) run, %d figure(s) compared, %d skipped as recorded: %s"
          % (3, len(compared), len(SKIPPED), "; ".join(sorted(SKIPPED))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
