#!/usr/bin/env python3
"""check_rubric_source.py - the page's rubric comes from the engine, not from a run.

The rubric is a property of the code: a check exists because kavacham.py grades on it. When the
page read the check list out of results/measurement.json, adding a check to the engine left the
page one measurement behind - it said eleven checks while the tool graded on twelve - and the only
way to fix it was to re-measure live hosts, which moved four unrelated published counts.

So the page reads results/rubric.json, which kavacham.py writes from RUBRIC itself. This guard
holds the two together:

  1. results/rubric.json is exactly what kavacham.py rubric --json prints now;
  2. app.js reads that file and does not read a rubric out of the measurement;
  3. the count the page prints is the engine's count.

    python3 scripts/check_rubric_source.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import kavacham  # noqa: E402

RUBRIC_JSON = os.path.join(ROOT, "results", "rubric.json")
APP_JS = os.path.join(ROOT, "app.js")


def main():
    failures = []

    want = json.loads(subprocess.run([sys.executable, os.path.join(ROOT, "kavacham.py"), "rubric", "--json"],
                                     capture_output=True, text=True, check=True).stdout)
    try:
        with open(RUBRIC_JSON, encoding="utf-8") as fh:
            have = json.load(fh)
    except FileNotFoundError:
        failures.append("results/rubric.json is missing; the page would have no rubric at all")
        have = None

    if have is not None and have != want:
        missing = sorted(set(want["rubric"]) - set(have.get("rubric", {})))
        extra = sorted(set(have.get("rubric", {})) - set(want["rubric"]))
        detail = []
        if missing:
            detail.append("missing from the page: " + ", ".join(missing))
        if extra:
            detail.append("on the page but not in the engine: " + ", ".join(extra))
        if not detail:
            detail.append("a cost, title or reason differs")
        failures.append("results/rubric.json is not what kavacham.py rubric --json prints ("
                        + "; ".join(detail) + "); run `python3 kavacham.py rubric --json > results/rubric.json`")

    with open(APP_JS, encoding="utf-8") as fh:
        app = fh.read()
    if "results/rubric.json" not in app:
        failures.append("app.js does not read results/rubric.json")
    if "renderRubric(m)" in app:
        failures.append("app.js still calls renderRubric without the engine's rubric, which falls back to the measurement")

    if have is not None:
        count = len(kavacham.RUBRIC)
        if have.get("checks") != count:
            failures.append("results/rubric.json says %r checks, the engine has %d"
                            % (have.get("checks"), count))

    if failures:
        for f in failures:
            print("FAIL " + f)
        return 1
    print("ok   the page's rubric is the engine's rubric: %d checks, from results/rubric.json" % len(kavacham.RUBRIC))
    return 0


if __name__ == "__main__":
    sys.exit(main())
