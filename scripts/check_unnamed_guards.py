#!/usr/bin/env python3
"""Run the guards no workflow names, and require a route that insists on all of them.

ci.yml names its guards one at a time. On 2027-01-02 that list held 13 of this
repository's 17, so four guards - the rubric source, the SVG claims, the unverified
exit and the staging check - had never run in CI. A CI that runs 13 of 17 guards is
not a weaker gate, it is a gate over a different project.

This computes the unnamed set from the workflows themselves rather than from a list,
so a guard added tomorrow is run without anyone remembering to add a step, and a step
deleted today is noticed by the guard it stopped running. loghawk's first run of this
shape found 31 of 39 guards unnamed and four defects that had been green in CI for days.

    python3 scripts/check_unnamed_guards.py
    python3 scripts/check_unnamed_guards.py --require-no-skips   # a skip is a failure
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
NAMED = re.compile(r"scripts/([A-Za-z0-9_]+\.py)")
TIMEOUT = 120

# Guards that cannot be run from here, and why. Each reason says what the guard asserts,
# because a reader has to be able to tell a decision from a hole.
EXCLUDED = {
    "check_guards_fail.py": "the fault harness; it copies the repository and commits faults into "
                            "the copy, which is a landing-time job, and running it here would "
                            "plant faults inside a run that is checking for them",
    "check_unnamed_guards.py": "this script: it excludes itself rather than recursing",
    "check_staged.py": "asserts the working tree matches the index, which is true during a "
                       "landing and false while anything is being edited; it runs in CI",
}


def named_in_workflows() -> set:
    named = set()
    for path in glob.glob(os.path.join(WORKFLOWS, "*.yml")):
        with open(path, encoding="utf-8") as handle:
            named.update(NAMED.findall(handle.read()))
    return named


def guards() -> list:
    found = [(p, []) for p in sorted(glob.glob(os.path.join(ROOT, "scripts", "check_*.py")))]
    for pattern in ("render_*.py", "build_*.py"):
        for path in sorted(glob.glob(os.path.join(ROOT, "scripts", pattern))):
            try:
                text = open(path, encoding="utf-8").read()
            except OSError:
                continue
            if "--check" in text:
                found.append((path, ["--check"]))
    return found


def scheduled_full_run() -> str | None:
    """The workflow that runs this script with --require-no-skips on a schedule."""
    for path in sorted(glob.glob(os.path.join(WORKFLOWS, "*.yml"))):
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        if "schedule:" in text and "check_unnamed_guards.py" in text and "--require-no-skips" in text:
            return os.path.basename(path)
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--require-no-skips", action="store_true",
                        help="a guard whose input is missing fails instead of skipping")
    parser.add_argument("--timeout", type=int, default=TIMEOUT)
    args = parser.parse_args(argv)

    named = named_in_workflows()
    enumerated = guards()
    if not enumerated:
        print("CANNOT DECIDE: no guard found on disk, so there is nothing to check", file=sys.stderr)
        return 3
    unnamed = [(p, extra) for p, extra in enumerated
               if os.path.basename(p) not in named and os.path.basename(p) not in EXCLUDED]
    print("%d of %d guard(s) are named in a workflow; %d unnamed, run here"
          % (len(enumerated) - len(unnamed), len(enumerated), len(unnamed)))

    failures = []
    skipped = []
    for path, extra in unnamed:
        name = os.path.basename(path)
        try:
            result = subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                                    capture_output=True, text=True, timeout=args.timeout)
        except subprocess.TimeoutExpired:
            failures.append(name)
            print("FAIL %-38s timeout after %ds" % (name, args.timeout), file=sys.stderr)
            continue
        tail = (result.stdout.strip().splitlines() or [""])[-1]
        if result.returncode == 0:
            print("ok   %-38s %s" % (name, tail[:90]))
        elif result.returncode == 3:
            skipped.append(name)
            print("skip %-38s %s" % (name, tail[:90]))
        else:
            failures.append(name)
            print("FAIL %-38s exit %d  %s" % (name, result.returncode, tail[:90]), file=sys.stderr)

    if args.require_no_skips:
        failures.extend(skipped)

    scheduled = scheduled_full_run()
    if args.require_no_skips and not scheduled:
        failures.append(".github/workflows")
        print("FAIL no scheduled workflow runs this script with --require-no-skips, so a guard "
              "whose input is missing would skip forever", file=sys.stderr)

    if failures:
        print("UNNAMED GUARDS: %d failure(s) among the %d guard(s) no workflow names"
              % (len(failures), len(unnamed)), file=sys.stderr)
        return 1
    print("ok   %d unnamed guard(s) pass%s"
          % (len(unnamed), ", and %s runs this with --require-no-skips" % scheduled if scheduled else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
