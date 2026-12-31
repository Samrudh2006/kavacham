#!/usr/bin/env python3
"""The page names the commit it was built from. Check the stamp is there and says something.

A page that cannot name its own build is the reason three lanes spent a morning arguing
against an audit that had measured a deploy two builds old. This check is small on purpose:
it fails when build.json is missing, malformed, or names a commit that is not in this repo.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHA = re.compile(r"^[0-9a-f]{40}$")


def main() -> int:
    path = os.path.join(ROOT, "build.json")
    problems = []
    doc = {}
    if not os.path.exists(path):
        problems.append("build.json is missing: the served page cannot name its build")
    else:
        try:
            doc = json.load(open(path))
        except Exception as exc:  # noqa: BLE001 - any parse error is the same problem
            problems.append("build.json does not parse: %s" % exc)
    if doc:
        sha = str(doc.get("sha", ""))
        if not SHA.match(sha):
            problems.append("build.json sha %r is not a 40-character commit hash" % sha)
        for key in ("commit", "written_at"):
            if not doc.get(key):
                problems.append("build.json has no %s" % key)
        if doc.get("short") and sha and doc["short"] != sha[:7]:
            problems.append("build.json short %r does not match its sha" % doc["short"])
        # The commit field was only required to be non-empty, so it could name one commit while
        # sha named another - the page prints the link and the tooling trusts the sha, and the two
        # would disagree with nothing failing. This repository writes it as a URL (stamp.yml), so
        # both forms are accepted and each is held to the sha beside it.
        commit = str(doc.get("commit") or "")
        if commit and SHA.match(sha):
            if commit.startswith("http"):
                if not commit.rstrip("/").endswith("/" + sha):
                    problems.append("build.json commit %r does not point at its own sha %s"
                                    % (commit, sha[:7]))
            elif SHA.match(commit) and commit != sha:
                problems.append("build.json commit %r is not its sha %s"
                                % (commit[:7], sha[:7]))
        if SHA.match(sha):
            # Only meaningful in a full clone; a shallow CI checkout simply does not have it.
            found = subprocess.run(
                ["git", "-C", ROOT, "cat-file", "-e", sha + "^{commit}"],
                capture_output=True,
            )
            if found.returncode != 0:
                shallow = subprocess.run(
                    ["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                    capture_output=True, text=True,
                ).stdout.strip()
                if shallow != "true":
                    problems.append("build.json names %s, which is not a commit in this repo" % sha[:7])
    if problems:
        for p in problems:
            print("build stamp: " + p, file=sys.stderr)
        return 1
    print("build stamp: 1 file checked, names %s" % doc.get("short", "?"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
